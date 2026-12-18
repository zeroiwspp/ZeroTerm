#pragma once

#include "core/types.hpp"

#include <algorithm>
#include <filesystem>
#include <string>
#include <unordered_map>

namespace zt {

enum class BackdropStyle : uint8_t {
    None = 0, // Clear (No Blur)
    Blur = 1, // Clear (Blur) — hardware GPU Gaussian blur
};

enum class BackgroundFit : uint8_t {
    Cover = 0,
    Contain = 1,
    Stretch = 2,
};

struct AppConfig {
    // [window]
    int cols = 120;
    int rows = 34;
    int padding = 8;
    float opacity = 0.80f;
    bool transparent_background = false;
    BackdropStyle backdrop = BackdropStyle::None;
    float backdrop_blur = 16.0f; // 0..60 px GPU Gaussian blur radius for Clear (Blur)
    std::string title_format = "ZeroTerm";
    bool auto_restore_session = true;

    // [font]
    std::string font_family = "Cascadia Mono";
    std::string font_fallback = "Consolas";
    float font_size = 11.5f;
    float line_height = 1.15f;

    // [terminal]
    int scrollback_lines = 10000;
    CursorStyle cursor_style = CursorStyle::Block;
    bool cursor_blink = true;
    bool mute_bell = false;
    bool copy_on_select = false;
    bool scroll_on_paste = true;
    bool allow_osc52_clipboard = false;
    std::string term = "xterm-256color";

    // [ssh]
    int keepalive_interval_sec = 30;
    int connect_timeout_sec = 10;
    bool strict_host_key_checking = true;

    // [background] (local image only — zero network access)
    std::string background_image;
    float background_opacity = 0.28f;    // 0.0..1.0 alpha
    float background_brightness = 1.0f;  // 0.1..2.0 multiplier
    float background_blur = 0.0f;        // 0..40 px radius
    BackgroundFit background_fit = BackgroundFit::Cover;

    // [colors]
    ColorPalette colors{};

    // [keybinds]
    std::unordered_map<std::string, std::string> keybinds{
        {"copy", "Ctrl+Shift+C"},
        {"paste", "Ctrl+Shift+V"},
        {"new_profile_dialog", "Ctrl+Shift+P"},
        {"open_settings", "Ctrl+,"},
        {"duplicate_tab", "Ctrl+Shift+D"},
        {"split_right", "Ctrl+Shift+E"},
        {"split_down", "Ctrl+Shift+O"},
        {"new_window", "Ctrl+Shift+N"},
        {"close_tab", "Ctrl+Shift+W"},
        {"next_tab", "Ctrl+Tab"},
        {"prev_tab", "Ctrl+Shift+Tab"},
        {"reload_config", "Ctrl+Shift+R"},
        {"font_increase", "Ctrl+="},
        {"font_decrease", "Ctrl+-"},
        {"font_reset", "Ctrl+0"},
    };
};

class ConfigManager {
public:
    [[nodiscard]] static std::filesystem::path app_data_dir();
    [[nodiscard]] static std::filesystem::path config_path();
    [[nodiscard]] static std::filesystem::path profiles_path();
    [[nodiscard]] static std::filesystem::path sessions_path();
    [[nodiscard]] static std::filesystem::path known_hosts_path();

    static void ensure_dirs();

    // Load from explicit path (for tests or custom config)
    [[nodiscard]] static AppConfig load_from_file(const std::filesystem::path& path, std::string* error_out = nullptr);
    [[nodiscard]] static AppConfig load_from_string(std::string_view toml_text, std::string* error_out = nullptr);

    // Load user config (creating default if missing)
    [[nodiscard]] static AppConfig load_default(std::string* error_out = nullptr);

    // Atomically persist AppConfig to disk (%APPDATA%\ZeroTerm\config.toml by default)
    [[nodiscard]] static bool save_to_file(const AppConfig& cfg, const std::filesystem::path& path, std::string* error_out = nullptr);
    [[nodiscard]] static bool save_default(const AppConfig& cfg, std::string* error_out = nullptr);
};

} // namespace zt
