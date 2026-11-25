#include "vt/parser.hpp"
#include "crypto/cng.hpp"

#include <algorithm>
#include <cstdio>

namespace zt {

VtParser::VtParser(TerminalBuffer& buffer) : buf_(buffer) {
    osc_buf_.reserve(256);
    reset();
}

void VtParser::reset() noexcept {
    state_ = State::Ground;
    utf8_.reset();
    clear_params();
    osc_buf_.clear();
}

void VtParser::clear_params() noexcept {
    params_.fill(0);
    param_count_ = 0;
    cur_param_has_digits_ = false;
    private_marker_ = 0;
    intermediate_count_ = 0;
}

int VtParser::param_or(size_t idx, int def) const noexcept {
    if (idx >= param_count_ || params_[idx] == 0) {
        return def;
    }
    return params_[idx];
}

void VtParser::feed(std::string_view data) {
    const auto* ptr = reinterpret_cast<const uint8_t*>(data.data());
    const size_t len = data.size();
    size_t i = 0;

    while (i < len) {
        // Hot path: batch plain printable ASCII while in Ground state and not mid-UTF8
        if (state_ == State::Ground && !utf8_.in_sequence()) {
            while (i < len && ptr[i] >= 0x20 && ptr[i] <= 0x7E) {
                buf_.put_char(static_cast<uint32_t>(ptr[i]));
                ++i;
            }
            if (i >= len) break;
        }

        process_byte(ptr[i]);
        ++i;
    }
}

void VtParser::execute_c0(uint8_t b) {
    switch (b) {
    case 0x07: // BEL
        if (buf_.on_bell) buf_.on_bell();
        break;
    case 0x08: // BS
        buf_.backspace();
        break;
    case 0x09: // HT
        buf_.tab(1);
        break;
    case 0x0A: // LF
    case 0x0B: // VT
    case 0x0C: // FF
        buf_.line_feed();
        if (buf_.modes().newline_mode) {
            buf_.carriage_return();
        }
        break;
    case 0x0D: // CR
        buf_.carriage_return();
        break;
    default:
        break;
    }
}

void VtParser::process_byte(uint8_t b) {
    // Anywhere transitions (per Paul Williams VT500 state diagram)
    if (b == 0x18 || b == 0x1A) { // CAN / SUB
        state_ = State::Ground;
        utf8_.reset();
        return;
    }
    if (b == 0x1B) { // ESC
        if (state_ == State::OscString) {
            state_ = State::OscEsc;
            return;
        }
        if (state_ == State::SosPmApcString || state_ == State::DcsIgnore) {
            state_ = State::SosPmApcEsc;
            return;
        }
        utf8_.reset();
        clear_params();
        state_ = State::Escape;
        return;
    }

    switch (state_) {
    case State::Ground: {
        if (b < 0x20 && !utf8_.in_sequence()) {
            execute_c0(b);
            return;
        }
        if (b == 0x7F && !utf8_.in_sequence()) {
            return; // DEL ignored
        }
        uint32_t cp = 0;
        bool reprocess = false;
        if (utf8_.feed(b, cp, reprocess)) {
            buf_.put_char(cp);
            if (reprocess) {
                process_byte(b);
            }
        }
        break;
    }

    case State::Escape: {
        if (b < 0x20) {
            execute_c0(b);
            return;
        }
        if (b == '[') {
            clear_params();
            state_ = State::CsiEntry;
        } else if (b == ']') {
            osc_buf_.clear();
            state_ = State::OscString;
        } else if (b == 'P') {
            state_ = State::DcsIgnore;
        } else if (b == 'X' || b == '^' || b == '_') {
            state_ = State::SosPmApcString;
        } else if (b >= 0x20 && b <= 0x2F) {
            if (intermediate_count_ < kMaxIntermediates) {
                intermediates_[intermediate_count_++] = b;
            }
            state_ = State::EscapeIntermediate;
        } else if (b >= 0x30 && b <= 0x7E) {
            esc_dispatch(b);
            state_ = State::Ground;
        } else {
            state_ = State::Ground;
        }
        break;
    }

    case State::EscapeIntermediate: {
        if (b < 0x20) {
            execute_c0(b);
            return;
        }
        if (b >= 0x20 && b <= 0x2F) {
            if (intermediate_count_ < kMaxIntermediates) {
                intermediates_[intermediate_count_++] = b;
            }
        } else if (b >= 0x30 && b <= 0x7E) {
            esc_dispatch(b);
            state_ = State::Ground;
        } else {
            state_ = State::Ground;
        }
        break;
    }

    case State::CsiEntry: {
        if (b < 0x20) {
            execute_c0(b);
            return;
        }
        if (b >= 0x3C && b <= 0x3F) { // '<', '=', '>', '?'
            private_marker_ = b;
            state_ = State::CsiParam;
        } else if (b >= '0' && b <= '9') {
            params_[0] = b - '0';
            param_count_ = 1;
            cur_param_has_digits_ = true;
            state_ = State::CsiParam;
        } else if (b == ';' || b == ':') {
            param_count_ = 2; // param[0]=0, starting param[1]
            cur_param_has_digits_ = false;
            state_ = State::CsiParam;
        } else if (b >= 0x20 && b <= 0x2F) {
            if (intermediate_count_ < kMaxIntermediates) {
                intermediates_[intermediate_count_++] = b;
            }
            state_ = State::CsiIntermediate;
        } else if (b >= 0x40 && b <= 0x7E) {
            csi_dispatch(b);
            state_ = State::Ground;
        } else {
            state_ = State::CsiIgnore;
        }
        break;
    }

    case State::CsiParam: {
        if (b < 0x20) {
            execute_c0(b);
            return;
        }
        if (b >= '0' && b <= '9') {
            if (param_count_ == 0) param_count_ = 1;
            const size_t idx = param_count_ - 1;
            if (idx < kMaxParams) {
                // Clamp to prevent int overflow on malicious CSI sequences
                int& v = params_[idx];
                if (v < 100000) {
                    v = v * 10 + (b - '0');
                }
            }
            cur_param_has_digits_ = true;
        } else if (b == ';' || b == ':') {
            if (param_count_ == 0) param_count_ = 1;
            if (param_count_ < kMaxParams) {
                ++param_count_;
            }
            cur_param_has_digits_ = false;
        } else if (b >= 0x20 && b <= 0x2F) {
            if (intermediate_count_ < kMaxIntermediates) {
                intermediates_[intermediate_count_++] = b;
            }
            state_ = State::CsiIntermediate;
        } else if (b >= 0x40 && b <= 0x7E) {
            csi_dispatch(b);
            state_ = State::Ground;
        } else {
            state_ = State::CsiIgnore;
        }
        break;
    }

    case State::CsiIntermediate: {
        if (b < 0x20) {
            execute_c0(b);
            return;
        }
        if (b >= 0x20 && b <= 0x2F) {
            if (intermediate_count_ < kMaxIntermediates) {
                intermediates_[intermediate_count_++] = b;
            }
        } else if (b >= 0x40 && b <= 0x7E) {
            csi_dispatch(b);
            state_ = State::Ground;
        } else {
            state_ = State::CsiIgnore;
        }
        break;
    }

    case State::CsiIgnore: {
        if (b >= 0x40 && b <= 0x7E) {
            state_ = State::Ground;
        }
        break;
    }

    case State::OscString: {
        if (b == 0x07) { // BEL terminates OSC
            osc_dispatch();
            osc_buf_.clear();
            state_ = State::Ground;
        } else if (b >= 0x20) {
            if (osc_buf_.size() < kMaxOscLen) {
                osc_buf_.push_back(static_cast<char>(b));
            }
        }
        break;
    }

    case State::OscEsc: {
        if (b == '\\') { // ST (ESC \) terminates OSC
            osc_dispatch();
            osc_buf_.clear();
            state_ = State::Ground;
        } else {
            // Unexpected char after ESC inside OSC -> treat as new ESC sequence
            osc_buf_.clear();
            clear_params();
            state_ = State::Escape;
            process_byte(b);
        }
        break;
    }

    case State::DcsIgnore:
    case State::SosPmApcString: {
        // Consume until ST (ESC \)
        break;
    }

    case State::SosPmApcEsc: {
        if (b == '\\') {
            state_ = State::Ground;
        } else {
            state_ = State::SosPmApcString;
        }
        break;
    }
    }
}

void VtParser::esc_dispatch(uint8_t final_byte) {
    if (intermediate_count_ == 0) {
        switch (final_byte) {
        case '7': // DECSC
            buf_.save_cursor();
            break;
        case '8': // DECRC
            buf_.restore_cursor();
            break;
        case 'D': // IND (Index)
            buf_.line_feed();
            break;
        case 'E': // NEL (Next Line)
            buf_.carriage_return();
            buf_.line_feed();
            break;
        case 'H': // HTS (Horizontal Tab Set)
            buf_.set_tab_stop();
            break;
        case 'M': // RI (Reverse Index)
            buf_.reverse_index();
            break;
        case 'c': // RIS (Full Reset)
            buf_.reset(true);
            break;
        default:
            break;
        }
    } else if (intermediate_count_ == 1 && intermediates_[0] == '#' && final_byte == '8') {
        // DECALN: Screen Alignment Pattern (fill with 'E')
        for (int r = 0; r < buf_.rows(); ++r) {
            buf_.move_cursor(r, 0);
            for (int c = 0; c < buf_.cols(); ++c) {
                buf_.put_char('E');
            }
        }
        buf_.move_cursor(0, 0);
    }
}

void VtParser::csi_dispatch(uint8_t final_byte) {
    // DECSCUSR: CSI Ps SP q (Cursor Style)
    if (intermediate_count_ == 1 && intermediates_[0] == ' ' && final_byte == 'q') {
        const int style = (param_count_ > 0) ? params_[0] : 0;
        switch (style) {
        case 0:
        case 1:
        case 2:
            buf_.set_cursor_style(CursorStyle::Block);
            break;
        case 3:
        case 4:
            buf_.set_cursor_style(CursorStyle::Underline);
            break;
        case 5:
        case 6:
            buf_.set_cursor_style(CursorStyle::Beam);
            break;
        default:
            break;
        }
        return;
    }

    if (private_marker_ == '?') {
        if (final_byte == 'h') {
            handle_dec_private_mode(true);
        } else if (final_byte == 'l') {
            handle_dec_private_mode(false);
        }
        return;
    }

    if (private_marker_ == '>') {
        // Secondary DA: CSI > c
        if (final_byte == 'c' && on_reply) {
            on_reply("\x1b[>0;10;1c");
        }
        return;
    }

    if (private_marker_ != 0 || intermediate_count_ != 0) {
        return;
    }

    switch (final_byte) {
    case '@': // ICH - Insert Blank Characters
        buf_.insert_chars(param_or(0, 1));
        break;
    case 'A': // CUU - Cursor Up
        buf_.move_cursor_rel(-param_or(0, 1), 0);
        break;
    case 'B': // CUD - Cursor Down
    case 'e': // VPR
        buf_.move_cursor_rel(param_or(0, 1), 0);
        break;
    case 'C': // CUF - Cursor Forward
    case 'a': // HPR
        buf_.move_cursor_rel(0, param_or(0, 1));
        break;
    case 'D': // CUB - Cursor Backward
        buf_.move_cursor_rel(0, -param_or(0, 1));
        break;
    case 'E': // CNL - Cursor Next Line
        buf_.move_cursor_rel(param_or(0, 1), 0);
        buf_.carriage_return();
        break;
    case 'F': // CPL - Cursor Previous Line
        buf_.move_cursor_rel(-param_or(0, 1), 0);
        buf_.carriage_return();
        break;
    case 'G': // CHA - Cursor Character Absolute
    case '`': // HPA
        buf_.move_cursor(buf_.cursor_row(), param_or(0, 1) - 1);
        break;
    case 'H': // CUP - Cursor Position
    case 'f': // HVP
        buf_.move_cursor(param_or(0, 1) - 1, param_or(1, 1) - 1);
        break;
    case 'I': // CHT - Cursor Horizontal Tabulation
        buf_.tab(param_or(0, 1));
        break;
    case 'J': // ED - Erase in Display
        buf_.erase_display(param_count_ > 0 ? params_[0] : 0);
        break;
    case 'K': // EL - Erase in Line
        buf_.erase_line(param_count_ > 0 ? params_[0] : 0);
        break;
    case 'L': // IL - Insert Lines
        buf_.insert_lines(param_or(0, 1));
        break;
    case 'M': // DL - Delete Lines
        buf_.delete_lines(param_or(0, 1));
        break;
    case 'P': // DCH - Delete Characters
        buf_.delete_chars(param_or(0, 1));
        break;
    case 'S': // SU - Scroll Up
        buf_.scroll_up(param_or(0, 1));
        break;
    case 'T': // SD - Scroll Down
        buf_.scroll_down(param_or(0, 1));
        break;
    case 'X': // ECH - Erase Characters
        buf_.erase_chars(param_or(0, 1));
        break;
    case 'Z': // CBT - Cursor Backward Tabulation
        buf_.back_tab(param_or(0, 1));
        break;
    case 'c': // Primary DA
        if (on_reply && (param_count_ == 0 || params_[0] == 0)) {
            on_reply("\x1b[?62;22c"); // VT220 + ANSI color
        }
        break;
    case 'd': // VPA - Vertical Position Absolute
        buf_.move_cursor(param_or(0, 1) - 1, buf_.cursor_col());
        break;
    case 'g': // TBC - Tab Clear
        buf_.clear_tab_stop(param_count_ > 0 ? params_[0] : 0);
        break;
    case 'h': // SM - Set Mode
        handle_ansi_mode(true);
        break;
    case 'l': // RM - Reset Mode
        handle_ansi_mode(false);
        break;
    case 'm': // SGR - Select Graphic Rendition
        handle_sgr();
        break;
    case 'n': // DSR - Device Status Report
        if (on_reply && param_count_ > 0) {
            if (params_[0] == 5) {
                on_reply("\x1b[0n");
            } else if (params_[0] == 6) {
                char resp[32];
                const int n = std::snprintf(
                    resp, sizeof(resp), "\x1b[%d;%dR",
                    buf_.cursor_row() + 1, buf_.cursor_col() + 1);
                if (n > 0) {
                    on_reply(std::string_view(resp, static_cast<size_t>(n)));
                }
            }
        }
        break;
    case 'r': { // DECSTBM - Set Top and Bottom Margins
        int top = param_or(0, 1) - 1;
        int bottom = (param_count_ >= 2 && params_[1] > 0) ? (params_[1] - 1) : (buf_.rows() - 1);
        buf_.set_scroll_region(top, bottom);
        break;
    }
    case 's': // SCOSC - Save Cursor Position
        buf_.save_cursor();
        break;
    case 'u': // SCORC - Restore Cursor Position
        buf_.restore_cursor();
        break;
    default:
        break;
    }
}

void VtParser::handle_sgr() {
    if (param_count_ == 0) {
        buf_.reset_pen();
        return;
    }

    for (size_t i = 0; i < param_count_; ++i) {
        const int p = params_[i];
        switch (p) {
        case 0: buf_.reset_pen(); break;
        case 1: buf_.set_attr(CellAttr::Bold, true); break;
        case 2: buf_.set_attr(CellAttr::Dim, true); break;
        case 3: buf_.set_attr(CellAttr::Italic, true); break;
        case 4: buf_.set_attr(CellAttr::Underline, true); break;
        case 5:
        case 6: buf_.set_attr(CellAttr::Blink, true); break;
        case 7: buf_.set_attr(CellAttr::Inverse, true); break;
        case 8: buf_.set_attr(CellAttr::Hidden, true); break;
        case 9: buf_.set_attr(CellAttr::Strikethrough, true); break;
        case 21:
        case 22:
            buf_.set_attr(CellAttr::Bold, false);
            buf_.set_attr(CellAttr::Dim, false);
            break;
        case 23: buf_.set_attr(CellAttr::Italic, false); break;
        case 24: buf_.set_attr(CellAttr::Underline, false); break;
        case 25: buf_.set_attr(CellAttr::Blink, false); break;
        case 27: buf_.set_attr(CellAttr::Inverse, false); break;
        case 28: buf_.set_attr(CellAttr::Hidden, false); break;
        case 29: buf_.set_attr(CellAttr::Strikethrough, false); break;

        // Standard foreground 30..37
        case 30: case 31: case 32: case 33:
        case 34: case 35: case 36: case 37:
            buf_.set_fg(PackedColor::indexed(static_cast<uint8_t>(p - 30)));
            break;
        case 38: { // Extended foreground (256-color or 24-bit RGB)
            if (i + 1 < param_count_) {
                if (params_[i + 1] == 5 && i + 2 < param_count_) {
                    buf_.set_fg(PackedColor::indexed(static_cast<uint8_t>(std::clamp(params_[i + 2], 0, 255))));
                    i += 2;
                } else if (params_[i + 1] == 2 && i + 4 < param_count_) {
                    buf_.set_fg(PackedColor::rgb(
                        static_cast<uint8_t>(std::clamp(params_[i + 2], 0, 255)),
                        static_cast<uint8_t>(std::clamp(params_[i + 3], 0, 255)),
                        static_cast<uint8_t>(std::clamp(params_[i + 4], 0, 255))));
                    i += 4;
                }
            }
            break;
        }
        case 39: buf_.set_fg(PackedColor::kDefault); break;

        // Standard background 40..47
        case 40: case 41: case 42: case 43:
        case 44: case 45: case 46: case 47:
            buf_.set_bg(PackedColor::indexed(static_cast<uint8_t>(p - 40)));
            break;
        case 48: { // Extended background (256-color or 24-bit RGB)
            if (i + 1 < param_count_) {
                if (params_[i + 1] == 5 && i + 2 < param_count_) {
                    buf_.set_bg(PackedColor::indexed(static_cast<uint8_t>(std::clamp(params_[i + 2], 0, 255))));
                    i += 2;
                } else if (params_[i + 1] == 2 && i + 4 < param_count_) {
                    buf_.set_bg(PackedColor::rgb(
                        static_cast<uint8_t>(std::clamp(params_[i + 2], 0, 255)),
                        static_cast<uint8_t>(std::clamp(params_[i + 3], 0, 255)),
                        static_cast<uint8_t>(std::clamp(params_[i + 4], 0, 255))));
                    i += 4;
                }
            }
            break;
        }
        case 49: buf_.set_bg(PackedColor::kDefault); break;

        // Bright foreground 90..97
        case 90: case 91: case 92: case 93:
        case 94: case 95: case 96: case 97:
            buf_.set_fg(PackedColor::indexed(static_cast<uint8_t>(p - 90 + 8)));
            break;

        // Bright background 100..107
        case 100: case 101: case 102: case 103:
        case 104: case 105: case 106: case 107:
            buf_.set_bg(PackedColor::indexed(static_cast<uint8_t>(p - 100 + 8)));
            break;

        default:
            break;
        }
    }
}

void VtParser::handle_dec_private_mode(bool set) {
    auto& m = buf_.modes();
    for (size_t i = 0; i < param_count_; ++i) {
        switch (params_[i]) {
        case 1: m.app_cursor_keys = set; break;
        case 6:
            m.origin_mode = set;
            buf_.move_cursor(0, 0);
            break;
        case 7: m.auto_wrap = set; break;
        case 9: m.mouse_tracking = set ? MouseTracking::X10 : MouseTracking::None; break;
        case 25:
            m.cursor_visible = set;
            buf_.mark_row_dirty(buf_.cursor_row());
            break;
        case 47:
        case 1047:
            if (set) buf_.enter_alt_screen(false);
            else buf_.leave_alt_screen(false);
            break;
        case 1048:
            if (set) buf_.save_cursor();
            else buf_.restore_cursor();
            break;
        case 1049:
            if (set) buf_.enter_alt_screen(true);
            else buf_.leave_alt_screen(true);
            break;
        case 1000:
            m.mouse_tracking = set ? MouseTracking::Normal : MouseTracking::None;
            break;
        case 1002:
            m.mouse_tracking = set ? MouseTracking::ButtonEvent : MouseTracking::None;
            break;
        case 1003:
            m.mouse_tracking = set ? MouseTracking::AnyEvent : MouseTracking::None;
            break;
        case 1004: m.focus_reporting = set; break;
        case 1006: m.mouse_sgr = set; break;
        case 1007: m.alt_scroll_mode = set; break;
        case 2004: m.bracketed_paste = set; break;
        default:
            break;
        }
    }
}

void VtParser::handle_ansi_mode(bool set) {
    auto& m = buf_.modes();
    for (size_t i = 0; i < param_count_; ++i) {
        switch (params_[i]) {
        case 4: m.insert_mode = set; break;
        case 20: m.newline_mode = set; break;
        default: break;
        }
    }
}

void VtParser::osc_dispatch() {
    const size_t semi = osc_buf_.find(';');
    if (semi == std::string::npos) return;

    const std::string_view cmd(osc_buf_.data(), semi);
    const std::string_view arg(osc_buf_.data() + semi + 1, osc_buf_.size() - semi - 1);

    if (cmd == "0" || cmd == "2") {
        buf_.set_title(arg);
    } else if (cmd == "52") {
        // OSC 52 ; Pc ; Pd  (Clipboard copy, RFC 4648 base64 payload)
        // Security: NEVER allow silent clipboard reads ("?"), and decode base64 strictly.
        const size_t second = arg.find(';');
        if (second != std::string_view::npos) {
            const std::string_view payload = arg.substr(second + 1);
            if (!payload.empty() && payload != "?" && buf_.on_clipboard_write) {
                if (auto decoded = crypto::base64_decode(payload); decoded && !decoded->empty()) {
                    const std::string_view text(
                        reinterpret_cast<const char*>(decoded->data()), decoded->size());
                    buf_.on_clipboard_write(text);
                }
            }
        }
    }
}

} // namespace zt
