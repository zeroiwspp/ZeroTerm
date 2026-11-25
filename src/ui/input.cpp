#include "ui/input.hpp"
#include "core/secure_string.hpp"
#include "core/utf8.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>

namespace zt::ui {

namespace {

UINT normalize_chord_vk(UINT vk) noexcept {
    if (vk == VK_ADD) return VK_OEM_PLUS;
    if (vk == VK_SUBTRACT) return VK_OEM_MINUS;
    if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9) return static_cast<UINT>('0' + (vk - VK_NUMPAD0));
    return vk;
}

const char* vk_to_key_name(UINT vk) noexcept {
    switch (vk) {
    case VK_TAB:        return "Tab";
    case VK_RETURN:     return "Enter";
    case VK_ESCAPE:     return "Esc";
    case VK_SPACE:      return "Space";
    case VK_BACK:       return "Backspace";
    case VK_DELETE:     return "Delete";
    case VK_INSERT:     return "Insert";
    case VK_HOME:       return "Home";
    case VK_END:        return "End";
    case VK_PRIOR:      return "PageUp";
    case VK_NEXT:       return "PageDown";
    case VK_LEFT:       return "Left";
    case VK_RIGHT:      return "Right";
    case VK_UP:         return "Up";
    case VK_DOWN:       return "Down";
    case VK_OEM_PLUS:   return "=";
    case VK_OEM_MINUS:  return "-";
    case VK_OEM_COMMA:  return ",";
    case VK_OEM_PERIOD: return ".";
    case VK_OEM_2:      return "/";
    case VK_OEM_1:      return ";";
    case VK_OEM_7:      return "'";
    case VK_OEM_4:      return "[";
    case VK_OEM_6:      return "]";
    case VK_OEM_5:      return "\\";
    case VK_OEM_3:      return "`";
    case VK_F1:         return "F1";
    case VK_F2:         return "F2";
    case VK_F3:         return "F3";
    case VK_F4:         return "F4";
    case VK_F5:         return "F5";
    case VK_F6:         return "F6";
    case VK_F7:         return "F7";
    case VK_F8:         return "F8";
    case VK_F9:         return "F9";
    case VK_F10:        return "F10";
    case VK_F11:        return "F11";
    case VK_F12:        return "F12";
    default:            return nullptr;
    }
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

bool is_modifier_vk(UINT vk) noexcept {
    switch (vk) {
    case VK_CONTROL:
    case VK_LCONTROL:
    case VK_RCONTROL:
    case VK_SHIFT:
    case VK_LSHIFT:
    case VK_RSHIFT:
    case VK_MENU:
    case VK_LMENU:
    case VK_RMENU:
    case VK_LWIN:
    case VK_RWIN:
    case VK_CAPITAL:
    case VK_NUMLOCK:
    case VK_SCROLL:
        return true;
    default:
        return false;
    }
}

ParsedChord parse_keybind_chord(std::string_view spec) noexcept {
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
        else if (tok == "space") out.vk = VK_SPACE;
        else if (tok == "backspace" || tok == "back") out.vk = VK_BACK;
        else if (tok == "delete" || tok == "del") out.vk = VK_DELETE;
        else if (tok == "insert" || tok == "ins") out.vk = VK_INSERT;
        else if (tok == "home") out.vk = VK_HOME;
        else if (tok == "end") out.vk = VK_END;
        else if (tok == "pageup" || tok == "pgup") out.vk = VK_PRIOR;
        else if (tok == "pagedown" || tok == "pgdn") out.vk = VK_NEXT;
        else if (tok == "left") out.vk = VK_LEFT;
        else if (tok == "right") out.vk = VK_RIGHT;
        else if (tok == "up") out.vk = VK_UP;
        else if (tok == "down") out.vk = VK_DOWN;
        else if (tok == "=" || tok == "plus") out.vk = VK_OEM_PLUS;
        else if (tok == "-" || tok == "minus") out.vk = VK_OEM_MINUS;
        else if (tok == "," || tok == "comma") out.vk = VK_OEM_COMMA;
        else if (tok == "." || tok == "period") out.vk = VK_OEM_PERIOD;
        else if (tok == "/" || tok == "slash") out.vk = VK_OEM_2;
        else if (tok == ";" || tok == "semicolon") out.vk = VK_OEM_1;
        else if (tok == "'" || tok == "quote") out.vk = VK_OEM_7;
        else if (tok == "[" || tok == "lbracket") out.vk = VK_OEM_4;
        else if (tok == "]" || tok == "rbracket") out.vk = VK_OEM_6;
        else if (tok == "\\" || tok == "backslash") out.vk = VK_OEM_5;
        else if (tok == "`" || tok == "grave") out.vk = VK_OEM_3;
        else if (tok.size() >= 2 && tok[0] == 'f') {
            int fnum = 0;
            bool digits = true;
            for (size_t i = 1; i < tok.size(); ++i) {
                if (tok[i] < '0' || tok[i] > '9') { digits = false; break; }
                fnum = fnum * 10 + (tok[i] - '0');
            }
            if (digits && fnum >= 1 && fnum <= 12) {
                out.vk = static_cast<UINT>(VK_F1 + (fnum - 1));
            }
        } else if (tok.size() == 1) {
            const char c = tok[0];
            if (c >= 'a' && c <= 'z') out.vk = static_cast<UINT>('A' + (c - 'a'));
            else if (c >= '0' && c <= '9') out.vk = static_cast<UINT>(c);
        }
    }
    return out;
}

std::string format_keybind_chord(UINT vk, bool ctrl, bool shift, bool alt) {
    if (is_modifier_vk(vk)) return {};
    const UINT norm = normalize_chord_vk(vk);

    std::string key_part;
    if (norm >= 'A' && norm <= 'Z') {
        key_part.push_back(static_cast<char>(norm));
    } else if (norm >= '0' && norm <= '9') {
        key_part.push_back(static_cast<char>(norm));
    } else if (const char* name = vk_to_key_name(norm)) {
        key_part = name;
    } else {
        return {};
    }

    std::string out;
    if (ctrl) out += "Ctrl+";
    if (shift) out += "Shift+";
    if (alt) out += "Alt+";
    out += key_part;
    return out;
}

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

    const UINT norm_vk = normalize_chord_vk(vk);

    for (const auto& [name, act] : kMap) {
        auto it = config.keybinds.find(name);
        if (it == config.keybinds.end() || it->second.empty()) continue;
        const ParsedChord chord = parse_keybind_chord(it->second);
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
