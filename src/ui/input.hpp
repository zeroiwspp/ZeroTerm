#pragma once

#include "config/config.hpp"
#include "vt/buffer.hpp"

#include <windows.h>

#include <optional>
#include <string>
#include <string_view>

namespace zt::ui {

enum class Action : uint8_t {
    None,
    Copy,
    Paste,
    NewProfileDialog,
    OpenSettings,
    DuplicateTab,
    SplitRight,
    SplitDown,
    NewWindow,
    CloseTab,
    NextTab,
    PrevTab,
    ReloadConfig,
    FontIncrease,
    FontDecrease,
    FontReset,
};

struct ParsedChord {
    bool ctrl = false;
    bool shift = false;
    bool alt = false;
    UINT vk = 0;

    bool operator==(const ParsedChord& o) const noexcept {
        return ctrl == o.ctrl && shift == o.shift && alt == o.alt && vk == o.vk;
    }
};

// Parse a config keybind string (e.g. "Ctrl+Shift+C", "Alt+F4") into a normalized chord.
[[nodiscard]] ParsedChord parse_keybind_chord(std::string_view spec) noexcept;

// Format a Win32 key press into a canonical config chord string (e.g. "Ctrl+Shift+C").
// Returns empty string for modifier-only or unsupported keys.
[[nodiscard]] std::string format_keybind_chord(UINT vk, bool ctrl, bool shift, bool alt);

// True if vk is a pure modifier/lock key (Ctrl, Shift, Alt, Win, CapsLock, etc.).
[[nodiscard]] bool is_modifier_vk(UINT vk) noexcept;

// Match a Win32 key press against configured [keybinds] in AppConfig.
[[nodiscard]] Action match_keybind(
    const AppConfig& config,
    UINT vk,
    bool ctrl,
    bool shift,
    bool alt) noexcept;

// Translate a non-character Win32 WM_KEYDOWN/WM_SYSKEYDOWN into VT/xterm bytes.
// Returns std::nullopt if the key should be handled by WM_CHAR instead.
[[nodiscard]] std::optional<std::string> translate_keydown(
    UINT vk,
    bool ctrl,
    bool shift,
    bool alt,
    const TerminalModes& modes);

// Translate a Unicode character from WM_CHAR into UTF-8 (with optional Alt ESC prefix).
[[nodiscard]] std::string translate_char(wchar_t ch, bool alt);

// Encode a mouse event for remote terminal tracking (X10 / Normal / SGR ?1006).
[[nodiscard]] std::string encode_mouse_event(
    int button_code,
    bool pressed,
    int col_zero_based,
    int row_zero_based,
    bool ctrl,
    bool shift,
    bool alt,
    const TerminalModes& modes);

// Native Win32 Clipboard helpers (UTF-16 <-> UTF-8).
[[nodiscard]] std::string clipboard_read_utf8(HWND hwnd);
bool clipboard_write_utf8(HWND hwnd, std::string_view utf8);

} // namespace zt::ui
