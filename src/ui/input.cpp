#include "ui/input.hpp"
#include "core/secure_string.hpp"
#include "core/utf8.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>

namespace zt::ui {

namespace {

struct ParsedChord {
    bool ctrl = false;
    bool shift = false;
    bool alt = false;
    UINT vk = 0;
};

ParsedChord parse_chord(std::string_view spec) noexcept {
    ParsedChord out{};
    size_t pos = 0;
    while (pos < spec.size()) {
        size_t plus = spec.find('+', pos);
        // Special-case "Ctrl++" where '+' itself is the key
        if (plus == pos) {
            out.vk = VK_OEM_PLUS;
            break;
        }
        if (plus == std::string_view::npos) plus = spec.size();
        std::string tok(spec.substr(pos, plus - pos));
        std::transform(tok.begin(), tok.end(), tok.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        pos = plus + 1;

        if (tok == "ctrl" || tok == "control") out.ctrl = true;
        else if (tok == "shift") out.shift = true;
        else if (tok == "alt") out.alt = true;
        else if (tok == "tab") out.vk = VK_TAB;
        else if (tok == "enter" || tok == "return") out.vk = VK_RETURN;
        else if (tok == "esc" || tok == "escape") out.vk = VK_ESCAPE;
        else if (tok == "=" || tok == "plus") out.vk = VK_OEM_PLUS;
        else if (tok == "-" || tok == "minus") out.vk = VK_OEM_MINUS;
        else if (tok == "," || tok == "comma") out.vk = VK_OEM_COMMA;
        else if (tok.size() == 1) {
            const char c = tok[0];
            if (c >= 'a' && c <= 'z') out.vk = static_cast<UINT>('A' + (c - 'a'));
            else if (c >= '0' && c <= '9') out.vk = static_cast<UINT>(c);
        }
    }
    return out;
}

int xterm_mod_code(bool shift, bool alt, bool ctrl) noexcept {
    int m = 1;
    if (shift) m += 1;
    if (alt) m += 2;
    if (ctrl) m += 4;
    return m;
}

std::string csi_modified(char final_byte, bool shift, bool alt, bool ctrl, bool app_cursor) {
    const int mod = xterm_mod_code(shift, alt, ctrl);
    if (mod == 1) {
        std::string s = app_cursor ? "\x1bO" : "\x1b[";
        s.push_back(final_byte);
        return s;
    }
    char buf[16];
    std::snprintf(buf, sizeof(buf), "\x1b[1;%d%c", mod, final_byte);
    return buf;
}

std::string csi_tilde(int code, bool shift, bool alt, bool ctrl) {
    const int mod = xterm_mod_code(shift, alt, ctrl);
    char buf[24];
    if (mod == 1) std::snprintf(buf, sizeof(buf), "\x1b[%d~", code);
    else std::snprintf(buf, sizeof(buf), "\x1b[%d;%d~", code, mod);
    return buf;
}

} // namespace

Action match_keybind(
    const AppConfig& config,
    UINT vk,
    bool ctrl,
    bool shift,
    bool alt) noexcept {
    static constexpr std::pair<const char*, Action> kMap[] = {
        {"copy", Action::Copy},
        {"paste", Action::Paste},
        {"new_profile_dialog", Action::NewProfileDialog},
        {"open_settings", Action::OpenSettings},
        {"duplicate_tab", Action::DuplicateTab},
        {"split_right", Action::SplitRight},
        {"split_down", Action::SplitDown},
        {"new_window", Action::NewWindow},
        {"close_tab", Action::CloseTab},
        {"next_tab", Action::NextTab},
        {"prev_tab", Action::PrevTab},
        {"reload_config", Action::ReloadConfig},
        {"font_increase", Action::FontIncrease},
        {"font_decrease", Action::FontDecrease},
        {"font_reset", Action::FontReset},
    };

    // Normalize numpad +/-/0 for font shortcuts
    UINT norm_vk = vk;
    if (vk == VK_ADD) norm_vk = VK_OEM_PLUS;
    else if (vk == VK_SUBTRACT) norm_vk = VK_OEM_MINUS;
    else if (vk == VK_NUMPAD0) norm_vk = '0';

    for (const auto& [name, act] : kMap) {
        auto it = config.keybinds.find(name);
        if (it == config.keybinds.end()) continue;
        const ParsedChord chord = parse_chord(it->second);
        if (chord.vk != 0 && chord.vk == norm_vk &&
            chord.ctrl == ctrl && chord.shift == shift && chord.alt == alt) {
            return act;
        }
    }
    return Action::None;
}

std::optional<std::string> translate_keydown(
    UINT vk,
    bool ctrl,
    bool shift,
    bool alt,
    const TerminalModes& modes) {
    const bool app = modes.app_cursor_keys;

    switch (vk) {
    case VK_UP:     return csi_modified('A', shift, alt, ctrl, app);
    case VK_DOWN:   return csi_modified('B', shift, alt, ctrl, app);
    case VK_RIGHT:  return csi_modified('C', shift, alt, ctrl, app);
    case VK_LEFT:   return csi_modified('D', shift, alt, ctrl, app);
    case VK_HOME:   return csi_modified('H', shift, alt, ctrl, app);
    case VK_END:    return csi_modified('F', shift, alt, ctrl, app);
    case VK_INSERT: return csi_tilde(2, shift, alt, ctrl);
    case VK_DELETE: return csi_tilde(3, shift, alt, ctrl);
    case VK_PRIOR:  return csi_tilde(5, shift, alt, ctrl);
    case VK_NEXT:   return csi_tilde(6, shift, alt, ctrl);

    case VK_F1:  return xterm_mod_code(shift, alt, ctrl) == 1 ? "\x1bOP" : csi_modified('P', shift, alt, ctrl, false);
    case VK_F2:  return xterm_mod_code(shift, alt, ctrl) == 1 ? "\x1bOQ" : csi_modified('Q', shift, alt, ctrl, false);
    case VK_F3:  return xterm_mod_code(shift, alt, ctrl) == 1 ? "\x1bOR" : csi_modified('R', shift, alt, ctrl, false);
    case VK_F4:  return xterm_mod_code(shift, alt, ctrl) == 1 ? "\x1bOS" : csi_modified('S', shift, alt, ctrl, false);
    case VK_F5:  return csi_tilde(15, shift, alt, ctrl);
    case VK_F6:  return csi_tilde(17, shift, alt, ctrl);
    case VK_F7:  return csi_tilde(18, shift, alt, ctrl);
    case VK_F8:  return csi_tilde(19, shift, alt, ctrl);
    case VK_F9:  return csi_tilde(20, shift, alt, ctrl);
    case VK_F10: return csi_tilde(21, shift, alt, ctrl);
    case VK_F11: return csi_tilde(23, shift, alt, ctrl);
    case VK_F12: return csi_tilde(24, shift, alt, ctrl);

    case VK_BACK:
        if (ctrl) return std::string("\x08", 1);
        return alt ? std::string("\x1b\x7f", 2) : std::string("\x7f", 1);

    case VK_TAB:
        if (shift) return std::string("\x1b[Z");
        return std::string("\t");

    case VK_RETURN:
        if (modes.newline_mode) return std::string("\r\n");
        return alt ? std::string("\x1b\r") : std::string("\r");

    case VK_ESCAPE:
        return std::string("\x1b", 1);

    default:
        break;
    }

    // Ctrl+Space -> NUL
    if (ctrl && !alt && vk == VK_SPACE) {
        return std::string("\0", 1);
    }

    // Ctrl+A .. Ctrl+Z (when Alt is NOT pressed, to avoid breaking AltGr on EU keyboards)
    if (ctrl && !alt && vk >= 'A' && vk <= 'Z') {
        const char ch = static_cast<char>(vk - 'A' + 1);
        return std::string(1, ch);
    }

    return std::nullopt;
}

std::string translate_char(wchar_t ch, bool alt) {
    if (ch == 0) return {};
    // Control chars already handled in WM_KEYDOWN (Return/Tab/Backspace/Escape/Ctrl+A-Z)
    if (ch < 0x20 || ch == 0x7F) return {};

    std::string out;
    if (alt) out.push_back('\x1b');
    append_utf8(out, static_cast<uint32_t>(ch));
    return out;
}

std::string encode_mouse_event(
    int button_code,
    bool pressed,
    int col_zero_based,
    int row_zero_based,
    bool ctrl,
    bool shift,
    bool alt,
    const TerminalModes& modes) {
    if (modes.mouse_tracking == MouseTracking::None) return {};

    int cb = button_code;
    if (shift) cb |= 4;
    if (alt) cb |= 8;
    if (ctrl) cb |= 16;

    const int x = std::max(1, col_zero_based + 1);
    const int y = std::max(1, row_zero_based + 1);

    if (modes.mouse_sgr) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "\x1b[<%d;%d;%d%c", cb, x, y, pressed ? 'M' : 'm');
        return buf;
    }

    // Legacy X10 / Normal encoding (clamped to 223)
    if (!pressed) cb = (cb & ~3) | 3;
    std::string out = "\x1b[M";
    out.push_back(static_cast<char>(32 + cb));
    out.push_back(static_cast<char>(32 + std::min(x, 223)));
    out.push_back(static_cast<char>(32 + std::min(y, 223)));
    return out;
}

std::string clipboard_read_utf8(HWND hwnd) {
    if (!OpenClipboard(hwnd)) return {};
    std::string result;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    if (h) {
        if (const auto* wptr = static_cast<const wchar_t*>(GlobalLock(h))) {
            result = wide_to_utf8(wptr);
            GlobalUnlock(h);
        }
    }
    CloseClipboard();
    return result;
}

bool clipboard_write_utf8(HWND hwnd, std::string_view utf8) {
    const std::wstring wide = utf8_to_wide(utf8);
    if (!OpenClipboard(hwnd)) return false;
    EmptyClipboard();
    const size_t bytes = (wide.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!mem) {
        CloseClipboard();
        return false;
    }
    if (void* dst = GlobalLock(mem)) {
        std::memcpy(dst, wide.c_str(), bytes);
        GlobalUnlock(mem);
        SetClipboardData(CF_UNICODETEXT, mem);
    } else {
        GlobalFree(mem);
    }
    CloseClipboard();
    return true;
}

} // namespace zt::ui
