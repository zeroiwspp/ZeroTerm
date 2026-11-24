#include "pty/conpty_session.hpp"
#include "core/secure_string.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <vector>

namespace zt {

namespace {

std::wstring search_exe_on_path(const wchar_t* name) {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = SearchPathW(nullptr, name, nullptr, MAX_PATH, buf, nullptr);
    if (n > 0 && n < MAX_PATH) {
        return std::wstring(buf, n);
    }
    return {};
}

std::wstring user_home_dir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = GetEnvironmentVariableW(L"USERPROFILE", buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        return std::wstring(buf, n);
    }
    return {};
}

} // namespace

ShellInfo ConPtySession::detect_powershell() {
    // 1. Prefer PowerShell 7 (pwsh.exe) via PATH or standard install locations
    if (auto p = search_exe_on_path(L"pwsh.exe"); !p.empty()) {
        return {std::move(p), "PowerShell 7", true};
    }

    std::vector<std::filesystem::path> pwsh7_candidates = {
        L"C:\\Program Files\\PowerShell\\7\\pwsh.exe",
        L"C:\\Program Files\\PowerShell\\7-preview\\pwsh.exe",
    };
    wchar_t local_app[MAX_PATH]{};
    if (const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, MAX_PATH); n > 0 && n < MAX_PATH) {
        pwsh7_candidates.push_back(std::filesystem::path(local_app) / L"Microsoft" / L"WindowsApps" / L"pwsh.exe");
    }
    for (const auto& cand : pwsh7_candidates) {
        std::error_code ec;
        if (std::filesystem::exists(cand, ec)) {
            return {cand.wstring(), "PowerShell 7", true};
        }
    }

    // 2. Fallback to Windows PowerShell 5.x (default built-in)
    if (auto p = search_exe_on_path(L"powershell.exe"); !p.empty()) {
        return {std::move(p), "Windows PowerShell", false};
    }
    return {L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "Windows PowerShell", false};
}

ShellInfo ConPtySession::detect_cmd() {
    wchar_t comspec[MAX_PATH]{};
    const DWORD n = GetEnvironmentVariableW(L"COMSPEC", comspec, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        return {std::wstring(comspec, n), "Command Prompt", false};
    }
    return {L"C:\\Windows\\System32\\cmd.exe", "Command Prompt", false};
}

ConPtySession::ConPtySession() = default;

ConPtySession::~ConPtySession() {
    stop();
}

void ConPtySession::set_state(SessionState s, std::string_view msg) {
    state_.store(s, std::memory_order_release);
    if (callbacks_.on_state_changed) {
        callbacks_.on_state_changed(s, msg);
    }
}

void ConPtySession::start(ProfileKind kind, int cols, int rows, ConPtyCallbacks callbacks) {
    stop();

    callbacks_ = std::move(callbacks);
    rx_ring_.clear();

    const ShellInfo info = (kind == ProfileKind::PowerShell) ? detect_powershell() : detect_cmd();
    shell_name_ = info.display_name;

    HANDLE pty_in_r = nullptr, pty_in_w = nullptr;
    HANDLE pty_out_r = nullptr, pty_out_w = nullptr;
    if (!CreatePipe(&pty_in_r, &pty_in_w, nullptr, 0) ||
        !CreatePipe(&pty_out_r, &pty_out_w, nullptr, 0)) {
        if (pty_in_r) CloseHandle(pty_in_r);
        if (pty_in_w) CloseHandle(pty_in_w);
        if (pty_out_r) CloseHandle(pty_out_r);
        if (pty_out_w) CloseHandle(pty_out_w);
        set_state(SessionState::Error, "Failed to create ConPTY pipes.");
        return;
    }

    const COORD size{
        static_cast<SHORT>(std::clamp(cols, 10, 500)),
        static_cast<SHORT>(std::clamp(rows, 2, 200)),
    };
    HPCON hpc = nullptr;
    const HRESULT hr = CreatePseudoConsole(size, pty_in_r, pty_out_w, 0, &hpc);
    // ConPTY duplicated the child-side pipe ends internally; close our copies now
    CloseHandle(pty_in_r);
    CloseHandle(pty_out_w);

    if (FAILED(hr) || !hpc) {
        CloseHandle(pty_in_w);
        CloseHandle(pty_out_r);
        set_state(SessionState::Error, "CreatePseudoConsole failed.");
        return;
    }

    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
    std::vector<uint8_t> attr_buf(attr_size);
    auto* attr_list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf.data());

    if (!InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size) ||
        !UpdateProcThreadAttribute(
            attr_list, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            hpc, sizeof(hpc), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(attr_list);
        ClosePseudoConsole(hpc);
        CloseHandle(pty_in_w);
        CloseHandle(pty_out_r);
        set_state(SessionState::Error, "Failed to attach ConPTY to process attributes.");
        return;
    }

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
    si.lpAttributeList = attr_list;

    std::wstring cmdline = L"\"" + info.exe_path + L"\"";
    if (kind == ProfileKind::PowerShell) {
        cmdline += L" -NoLogo";
    }
    const std::wstring cwd = user_home_dir();

    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(
        nullptr,
        cmdline.data(),
        nullptr,
        nullptr,
        FALSE,
        EXTENDED_STARTUPINFO_PRESENT,
        nullptr,
        cwd.empty() ? nullptr : cwd.c_str(),
        &si.StartupInfo,
        &pi);

    DeleteProcThreadAttributeList(attr_list);

    if (!ok) {
        ClosePseudoConsole(hpc);
        CloseHandle(pty_in_w);
        CloseHandle(pty_out_r);
        set_state(SessionState::Error, "Failed to start " + info.display_name + ".");
        return;
    }

    CloseHandle(pi.hThread);

    {
        std::scoped_lock lk(io_mutex_);
        hpc_ = hpc;
        pipe_in_w_ = pty_in_w;
        pipe_out_r_ = pty_out_r;
        proc_handle_ = pi.hProcess;
    }

    set_state(SessionState::Connected, "Running " + info.display_name);

    reader_ = std::jthread([this](std::stop_token st) {
        reader_main(st);
    });
}

void ConPtySession::stop() {
    if (reader_.joinable()) {
        reader_.request_stop();
    }

    HPCON hpc = nullptr;
    HANDLE in_w = nullptr;
    HANDLE proc = nullptr;
    {
        std::scoped_lock lk(io_mutex_);
        hpc = static_cast<HPCON>(hpc_);
        hpc_ = nullptr;
        in_w = static_cast<HANDLE>(pipe_in_w_);
        pipe_in_w_ = nullptr;
        proc = static_cast<HANDLE>(proc_handle_);
        proc_handle_ = nullptr;
    }

    // Closing HPCON closes the PTY output side, immediately unblocking ReadFile on reader_
    if (hpc) ClosePseudoConsole(hpc);
    if (in_w) CloseHandle(in_w);

    if (reader_.joinable()) {
        reader_.join();
    }

    HANDLE out_r = nullptr;
    {
        std::scoped_lock lk(io_mutex_);
        out_r = static_cast<HANDLE>(pipe_out_r_);
        pipe_out_r_ = nullptr;
    }
    if (out_r) CloseHandle(out_r);

    if (proc) {
        if (WaitForSingleObject(proc, 150) == WAIT_TIMEOUT) {
            TerminateProcess(proc, 0);
        }
        CloseHandle(proc);
    }
}

void ConPtySession::send(std::string_view bytes) {
    if (bytes.empty()) return;
    std::scoped_lock lk(io_mutex_);
    if (!pipe_in_w_) return;
    HANDLE h = static_cast<HANDLE>(pipe_in_w_);
    size_t sent = 0;
    while (sent < bytes.size()) {
        DWORD written = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(bytes.size() - sent, 16384));
        if (!WriteFile(h, bytes.data() + sent, chunk, &written, nullptr) || written == 0) {
            break;
        }
        sent += written;
    }
}

void ConPtySession::resize(int cols, int rows) {
    std::scoped_lock lk(io_mutex_);
    if (!hpc_) return;
    const COORD size{
        static_cast<SHORT>(std::clamp(cols, 10, 500)),
        static_cast<SHORT>(std::clamp(rows, 2, 200)),
    };
    (void)ResizePseudoConsole(static_cast<HPCON>(hpc_), size);
}

void ConPtySession::push_rx_blocking(std::span<const uint8_t> data, std::stop_token st) {
    size_t offset = 0;
    while (offset < data.size() && !st.stop_requested()) {
        const size_t written = rx_ring_.write(data.subspan(offset));
        offset += written;
        if (written > 0 && callbacks_.on_data_ready) {
            callbacks_.on_data_ready();
        }
        if (offset < data.size()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
}

void ConPtySession::reader_main(std::stop_token st) {
    HANDLE out_r = nullptr;
    {
        std::scoped_lock lk(io_mutex_);
        out_r = static_cast<HANDLE>(pipe_out_r_);
    }
    if (!out_r) return;

    std::array<uint8_t, 16384> buf{};
    while (!st.stop_requested()) {
        DWORD read_bytes = 0;
        const BOOL ok = ReadFile(out_r, buf.data(), static_cast<DWORD>(buf.size()), &read_bytes, nullptr);
        if (!ok || read_bytes == 0) {
            break;
        }
        push_rx_blocking(std::span<const uint8_t>(buf.data(), read_bytes), st);
    }

    if (!st.stop_requested()) {
        DWORD exit_code = 0;
        {
            std::scoped_lock lk(io_mutex_);
            if (proc_handle_) {
                (void)WaitForSingleObject(static_cast<HANDLE>(proc_handle_), 250);
                (void)GetExitCodeProcess(static_cast<HANDLE>(proc_handle_), &exit_code);
            }
        }
        set_state(SessionState::Disconnected,
                  shell_name_ + " exited (code " + std::to_string(exit_code) + ")");
    }
}

} // namespace zt
