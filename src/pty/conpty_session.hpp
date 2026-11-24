#pragma once

#include "config/profile_store.hpp"
#include "core/ring_buffer.hpp"
#include "ssh/ssh_session.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>

namespace zt {

struct ConPtyCallbacks {
    std::function<void()> on_data_ready;
    std::function<void(SessionState, std::string_view message)> on_state_changed;
};

struct ShellInfo {
    std::wstring exe_path;
    std::string display_name; // e.g. "PowerShell 7" / "Windows PowerShell" / "Command Prompt"
    bool is_pwsh7 = false;
};

// Native Windows ConPTY (CreatePseudoConsole) local shell session for PowerShell (7 -> 5 fallback) & CMD.
class ConPtySession {
public:
    ConPtySession();
    ~ConPtySession();

    ConPtySession(const ConPtySession&) = delete;
    ConPtySession& operator=(const ConPtySession&) = delete;

    // Detect best available PowerShell (pwsh 7 first, then Windows PowerShell 5.x) or cmd.exe.
    [[nodiscard]] static ShellInfo detect_powershell();
    [[nodiscard]] static ShellInfo detect_cmd();

    void start(ProfileKind kind, int cols, int rows, ConPtyCallbacks callbacks);
    void stop();

    void send(std::string_view bytes);
    void resize(int cols, int rows);

    [[nodiscard]] size_t drain_rx(std::span<uint8_t> out) noexcept {
        return rx_ring_.read(out);
    }

    [[nodiscard]] SessionState state() const noexcept {
        return state_.load(std::memory_order_acquire);
    }

    [[nodiscard]] const std::string& shell_name() const noexcept { return shell_name_; }

private:
    void set_state(SessionState s, std::string_view msg);
    void reader_main(std::stop_token st);
    void push_rx_blocking(std::span<const uint8_t> data, std::stop_token st);

    ConPtyCallbacks callbacks_{};
    std::string shell_name_;
    std::atomic<SessionState> state_{SessionState::Idle};
    SpscByteRing<262144> rx_ring_;

    std::mutex io_mutex_;
    void* hpc_ = nullptr;         // HPCON
    void* pipe_in_w_ = nullptr;   // HANDLE (write stdin to ConPTY)
    void* pipe_out_r_ = nullptr;  // HANDLE (read stdout from ConPTY)
    void* proc_handle_ = nullptr; // HANDLE (child process)

    std::jthread reader_;
};

} // namespace zt
