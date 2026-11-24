#include "config/config.hpp"
#include "config/profile_store.hpp"
#include "core/secure_string.hpp"
#include "ui/window.hpp"

#include <winsock2.h>
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <shellapi.h>

#include <algorithm>
#include <optional>
#include <string>

namespace {

// Parse optional CLI target: [user@]host[:port] or --profile <name>
std::optional<zt::SshProfile> parse_command_line() {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return std::nullopt;

    std::optional<zt::SshProfile> result;
    if (argc >= 3 && std::wstring_view(argv[1]) == L"--profile") {
        zt::ProfileStore store(zt::ConfigManager::profiles_path());
        (void)store.load();
        if (const auto* found = store.find_by_name(zt::wide_to_utf8(argv[2]))) {
            result = *found;
        }
    } else if (argc >= 2 && argv[1][0] != L'-') {
        std::string target = zt::wide_to_utf8(argv[1]);
        zt::SshProfile p;
        const size_t at = target.find('@');
        if (at != std::string::npos) {
            p.username = target.substr(0, at);
            target = target.substr(at + 1);
        }
        const size_t colon = target.rfind(':');
        if (colon != std::string::npos && target.find(']') == std::string::npos) {
            try {
                p.port = static_cast<uint16_t>(std::clamp(std::stoi(target.substr(colon + 1)), 1, 65535));
                target = target.substr(0, colon);
            } catch (...) {}
        }
        p.host = target;
        p.name = p.username.empty() ? p.host : (p.username + "@" + p.host);
        if (!p.host.empty()) result = std::move(p);
    }

    LocalFree(argv);
    return result;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR, int ncmdshow) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        MessageBoxW(nullptr, L"Failed to initialize Winsock2.", L"ZeroTerm", MB_ICONERROR);
        return 1;
    }

    (void)CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES};
    InitCommonControlsEx(&icc);

    int exit_code = 0;
    auto& wm = zt::ui::WindowManager::instance();
    if (!wm.create_window(hinst, ncmdshow, parse_command_line())) {
        MessageBoxW(nullptr, L"Failed to initialize Direct2D / Win32 window.", L"ZeroTerm", MB_ICONERROR);
        exit_code = 1;
    } else {
        exit_code = wm.run_message_loop();
    }

    CoUninitialize();
    WSACleanup();
    return exit_code;
}
