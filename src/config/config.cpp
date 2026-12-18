#include "config/config.hpp"
#include "config/toml_mini.hpp"
#include "core/secure_string.hpp"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <fstream>
#include <sstream>

namespace zt {

namespace {

constexpr const char* kDefaultConfigToml = R"(# ZeroTerm Configuration

[window]
cols = 120
rows = 34
padding = 8
opacity = 0.80
transparent_background = false
backdrop = "none"
backdrop_blur = 16.0
title_format = "ZeroTerm"

[font]
family = "Cascadia Mono"
fallback = "Consolas"
size = 11.5
line_height = 1.15

[terminal]
scrollback_lines = 10000
cursor_style = "block"
cursor_blink = true
mute_bell = false
copy_on_select = false
scroll_on_paste = true
term = "xterm-256color"

[ssh]
keepalive_interval_sec = 30
connect_timeout_sec = 10
strict_host_key_checking = true

[colors]
background = "#0D1117"
foreground = "#E6EDF3"
cursor = "#58A6FF"
selection_bg = "#264F78"
tab_bar_bg = "#161B22"
tab_active_bg = "#0D1117"
tab_active_fg = "#E6EDF3"
tab_inactive_fg = "#8B949E"
accent = "#58A6FF"
palette = [
  "#484F58", "#FF7B72", "#3FB950", "#D29922", "#58A6FF", "#BC8CFF", "#39C5CF", "#B1BAC4",
  "#6E7681", "#FFA198", "#56D364", "#E3B341", "#79C0FF", "#D2A8FF", "#56D4DD", "#F0F6FC"
]
)";

void parse_color(const toml::Table& tbl, std::string_view key, Color& dst) {
    if (auto s = toml::find_string(tbl, key)) {
        Color parsed;
        if (Color::from_hex(*s, parsed)) {
            dst = parsed;
        }
    }
}

AppConfig parse_toml_table(const toml::Table& root) {
    AppConfig cfg;

    if (const auto* win = toml::find_table(root, "window")) {
        if (auto v = toml::find_int(*win, "cols")) cfg.cols = std::clamp(static_cast<int>(*v), 20, 500);
        if (auto v = toml::find_int(*win, "rows")) cfg.rows = std::clamp(static_cast<int>(*v), 5, 200);
        if (auto v = toml::find_int(*win, "padding")) cfg.padding = std::clamp(static_cast<int>(*v), 0, 64);
        if (auto v = toml::find_number(*win, "opacity")) cfg.opacity = std::clamp(static_cast<float>(*v), 0.0f, 1.0f);
        if (auto v = toml::find_bool(*win, "transparent_background")) cfg.transparent_background = *v;
        if (auto v = toml::find_string(*win, "title_format")) cfg.title_format = std::string(*v);
        if (auto v = toml::find_bool(*win, "auto_restore_session")) cfg.auto_restore_session = *v;
        if (auto v = toml::find_string(*win, "backdrop")) {
            if (*v == "blur" || *v == "acrylic") cfg.backdrop = BackdropStyle::Blur;
            else cfg.backdrop = BackdropStyle::None;
        }
        if (auto v = toml::find_number(*win, "backdrop_blur")) {
            cfg.backdrop_blur = std::clamp(static_cast<float>(*v), 0.0f, 60.0f);
        }
    }

    if (const auto* font = toml::find_table(root, "font")) {
        if (auto v = toml::find_string(*font, "family")) cfg.font_family = std::string(*v);
        if (auto v = toml::find_string(*font, "fallback")) cfg.font_fallback = std::string(*v);
        if (auto v = toml::find_number(*font, "size")) cfg.font_size = std::clamp(static_cast<float>(*v), 6.0f, 48.0f);
        if (auto v = toml::find_number(*font, "line_height")) cfg.line_height = std::clamp(static_cast<float>(*v), 0.8f, 2.5f);
    }

    if (const auto* term = toml::find_table(root, "terminal")) {
        if (auto v = toml::find_int(*term, "scrollback_lines"))
            cfg.scrollback_lines = std::clamp(static_cast<int>(*v), 0, 200000);
        if (auto v = toml::find_bool(*term, "cursor_blink")) cfg.cursor_blink = *v;
        if (auto v = toml::find_bool(*term, "mute_bell")) cfg.mute_bell = *v;
        if (auto v = toml::find_bool(*term, "copy_on_select")) cfg.copy_on_select = *v;
        if (auto v = toml::find_bool(*term, "scroll_on_paste")) cfg.scroll_on_paste = *v;
        if (auto v = toml::find_bool(*term, "allow_osc52_clipboard")) cfg.allow_osc52_clipboard = *v;
        if (auto v = toml::find_string(*term, "term")) cfg.term = std::string(*v);
        if (auto v = toml::find_string(*term, "cursor_style")) {
            if (*v == "beam") cfg.cursor_style = CursorStyle::Beam;
            else if (*v == "underline") cfg.cursor_style = CursorStyle::Underline;
            else cfg.cursor_style = CursorStyle::Block;
        }
    }

    if (const auto* ssh = toml::find_table(root, "ssh")) {
        if (auto v = toml::find_int(*ssh, "keepalive_interval_sec"))
            cfg.keepalive_interval_sec = std::clamp(static_cast<int>(*v), 0, 600);
        if (auto v = toml::find_int(*ssh, "connect_timeout_sec"))
            cfg.connect_timeout_sec = std::clamp(static_cast<int>(*v), 1, 120);
        if (auto v = toml::find_bool(*ssh, "strict_host_key_checking"))
            cfg.strict_host_key_checking = *v;
    }

    if (const auto* bg = toml::find_table(root, "background")) {
        if (auto v = toml::find_string(*bg, "image")) cfg.background_image = std::string(*v);
        if (auto v = toml::find_number(*bg, "opacity")) cfg.background_opacity = std::clamp(static_cast<float>(*v), 0.0f, 1.0f);
        if (auto v = toml::find_number(*bg, "brightness")) cfg.background_brightness = std::clamp(static_cast<float>(*v), 0.1f, 2.0f);
        if (auto v = toml::find_number(*bg, "blur")) cfg.background_blur = std::clamp(static_cast<float>(*v), 0.0f, 40.0f);
        if (auto v = toml::find_string(*bg, "fit")) {
            if (*v == "contain") cfg.background_fit = BackgroundFit::Contain;
            else if (*v == "stretch") cfg.background_fit = BackgroundFit::Stretch;
            else cfg.background_fit = BackgroundFit::Cover;
        }
    }

    if (const auto* colors = toml::find_table(root, "colors")) {
        parse_color(*colors, "background", cfg.colors.background);
        parse_color(*colors, "foreground", cfg.colors.foreground);
        parse_color(*colors, "cursor", cfg.colors.cursor);
        parse_color(*colors, "selection_bg", cfg.colors.selection_bg);
        parse_color(*colors, "tab_bar_bg", cfg.colors.tab_bar_bg);
        parse_color(*colors, "tab_active_bg", cfg.colors.tab_active_bg);
        parse_color(*colors, "tab_active_fg", cfg.colors.tab_active_fg);
        parse_color(*colors, "tab_inactive_fg", cfg.colors.tab_inactive_fg);
        parse_color(*colors, "accent", cfg.colors.accent);

        if (const auto* pal = toml::find_array(*colors, "palette")) {
            const size_t n = std::min<size_t>(pal->size(), 16);
            for (size_t i = 0; i < n; ++i) {
                if (const auto* s = (*pal)[i].as_string()) {
                    Color c;
                    if (Color::from_hex(*s, c)) {
                        cfg.colors.ansi[i] = c;
                    }
                }
            }
        }
    }

    if (const auto* kb = toml::find_table(root, "keybinds")) {
        for (const auto& [k, v] : *kb) {
            if (const auto* s = v.as_string()) {
                cfg.keybinds[k] = *s;
            }
        }
    }

    return cfg;
}

} // namespace

std::filesystem::path ConfigManager::app_data_dir() {
    PWSTR appdata = nullptr;
    std::filesystem::path base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &appdata)) && appdata) {
        base = std::filesystem::path(appdata) / L"ZeroTerm";
        CoTaskMemFree(appdata);
    } else {
        base = std::filesystem::current_path() / L".zeroterm";
    }
    return base;
}

std::filesystem::path ConfigManager::config_path() {
    return app_data_dir() / L"config.toml";
}

std::filesystem::path ConfigManager::profiles_path() {
    return app_data_dir() / L"profiles.toml";
}

std::filesystem::path ConfigManager::sessions_path() {
    return app_data_dir() / L"sessions.toml";
}

std::filesystem::path ConfigManager::known_hosts_path() {
    return app_data_dir() / L"known_hosts";
}

void ConfigManager::ensure_dirs() {
    std::error_code ec;
    std::filesystem::create_directories(app_data_dir(), ec);
}

AppConfig ConfigManager::load_from_string(std::string_view toml_text, std::string* error_out) {
    auto parsed = toml::parse(toml_text);
    if (!parsed.ok) {
        if (error_out) {
            *error_out = parsed.error + " at line " + std::to_string(parsed.error_line);
        }
        return AppConfig{};
    }
    return parse_toml_table(parsed.root);
}

AppConfig ConfigManager::load_from_file(const std::filesystem::path& path, std::string* error_out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (error_out) *error_out = "Config file not found";
        return AppConfig{};
    }
    std::ostringstream oss;
    oss << in.rdbuf();
    return load_from_string(oss.str(), error_out);
}

AppConfig ConfigManager::load_default(std::string* error_out) {
    ensure_dirs();
    const auto path = config_path();
    if (!std::filesystem::exists(path)) {
        std::ofstream out(path, std::ios::binary);
        if (out) {
            out << kDefaultConfigToml;
        }
    }
    return load_from_file(path, error_out);
}

namespace {

std::string color_to_hex(Color c) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "#%02X%02X%02X", c.r, c.g, c.b);
    return buf;
}

const char* backdrop_to_string(BackdropStyle b) noexcept {
    switch (b) {
    case BackdropStyle::Blur: return "blur";
    case BackdropStyle::None:
    default: return "none";
    }
}

const char* cursor_style_to_string(CursorStyle s) noexcept {
    switch (s) {
    case CursorStyle::Beam: return "beam";
    case CursorStyle::Underline: return "underline";
    case CursorStyle::Block:
    default: return "block";
    }
}

const char* background_fit_to_string(BackgroundFit f) noexcept {
    switch (f) {
    case BackgroundFit::Contain: return "contain";
    case BackgroundFit::Stretch: return "stretch";
    case BackgroundFit::Cover:
    default: return "cover";
    }
}

} // namespace

bool ConfigManager::save_to_file(const AppConfig& cfg, const std::filesystem::path& path, std::string* error_out) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }

    std::filesystem::path tmp = path;
    tmp += L".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            if (error_out) *error_out = "Unable to open temporary config file for writing.";
            return false;
        }
        out << "# ZeroTerm Configuration\n\n";
        out << "[window]\n";
        out << "cols = " << cfg.cols << "\n";
        out << "rows = " << cfg.rows << "\n";
        out << "padding = " << cfg.padding << "\n";
        out << "opacity = " << cfg.opacity << "\n";
        out << "transparent_background = " << (cfg.transparent_background ? "true" : "false") << "\n";
        out << "backdrop = " << toml::quote_string(backdrop_to_string(cfg.backdrop)) << "\n";
        out << "backdrop_blur = " << cfg.backdrop_blur << "\n";
        out << "title_format = " << toml::quote_string(cfg.title_format) << "\n";
        out << "auto_restore_session = " << (cfg.auto_restore_session ? "true" : "false") << "\n\n";

        out << "[font]\n";
        out << "family = " << toml::quote_string(cfg.font_family) << "\n";
        out << "fallback = " << toml::quote_string(cfg.font_fallback) << "\n";
        out << "size = " << cfg.font_size << "\n";
        out << "line_height = " << cfg.line_height << "\n\n";

        out << "[terminal]\n";
        out << "scrollback_lines = " << cfg.scrollback_lines << "\n";
        out << "cursor_style = " << toml::quote_string(cursor_style_to_string(cfg.cursor_style)) << "\n";
        out << "cursor_blink = " << (cfg.cursor_blink ? "true" : "false") << "\n";
        out << "mute_bell = " << (cfg.mute_bell ? "true" : "false") << "\n";
        out << "copy_on_select = " << (cfg.copy_on_select ? "true" : "false") << "\n";
        out << "scroll_on_paste = " << (cfg.scroll_on_paste ? "true" : "false") << "\n";
        out << "allow_osc52_clipboard = " << (cfg.allow_osc52_clipboard ? "true" : "false") << "\n";
        out << "term = " << toml::quote_string(cfg.term) << "\n\n";

        out << "[ssh]\n";
        out << "keepalive_interval_sec = " << cfg.keepalive_interval_sec << "\n";
        out << "connect_timeout_sec = " << cfg.connect_timeout_sec << "\n";
        out << "strict_host_key_checking = " << (cfg.strict_host_key_checking ? "true" : "false") << "\n\n";

        out << "[background]\n";
        out << "image = " << toml::quote_string(cfg.background_image) << "\n";
        out << "opacity = " << cfg.background_opacity << "\n";
        out << "brightness = " << cfg.background_brightness << "\n";
        out << "blur = " << cfg.background_blur << "\n";
        out << "fit = " << toml::quote_string(background_fit_to_string(cfg.background_fit)) << "\n\n";

        out << "[colors]\n";
        out << "background = " << toml::quote_string(color_to_hex(cfg.colors.background)) << "\n";
        out << "foreground = " << toml::quote_string(color_to_hex(cfg.colors.foreground)) << "\n";
        out << "cursor = " << toml::quote_string(color_to_hex(cfg.colors.cursor)) << "\n";
        out << "selection_bg = " << toml::quote_string(color_to_hex(cfg.colors.selection_bg)) << "\n";
        out << "tab_bar_bg = " << toml::quote_string(color_to_hex(cfg.colors.tab_bar_bg)) << "\n";
        out << "tab_active_bg = " << toml::quote_string(color_to_hex(cfg.colors.tab_active_bg)) << "\n";
        out << "tab_active_fg = " << toml::quote_string(color_to_hex(cfg.colors.tab_active_fg)) << "\n";
        out << "tab_inactive_fg = " << toml::quote_string(color_to_hex(cfg.colors.tab_inactive_fg)) << "\n";
        out << "accent = " << toml::quote_string(color_to_hex(cfg.colors.accent)) << "\n";
        out << "palette = [\n  ";
        for (size_t i = 0; i < 16; ++i) {
            out << toml::quote_string(color_to_hex(cfg.colors.ansi[i]));
            if (i + 1 < 16) out << (i == 7 ? ",\n  " : ", ");
        }
        out << "\n]\n\n";

        out << "[keybinds]\n";
        for (const auto& [k, v] : cfg.keybinds) {
            out << k << " = " << toml::quote_string(v) << "\n";
        }
        out.flush();
        if (!out) {
            if (error_out) *error_out = "Failed to flush config file.";
            return false;
        }
    }

    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        if (error_out) *error_out = "Atomic replace of config.toml failed.";
        return false;
    }
    return true;
}

bool ConfigManager::save_default(const AppConfig& cfg, std::string* error_out) {
    ensure_dirs();
    return save_to_file(cfg, config_path(), error_out);
}

} // namespace zt
