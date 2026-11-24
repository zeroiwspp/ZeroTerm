#pragma once

#include <cstdint>
#include <string>

namespace zt {

// Zero-allocation streaming UTF-8 decoder.
// Returns true when a complete codepoint (or U+FFFD replacement on invalid sequence) is ready.
class Utf8Decoder {
public:
    static constexpr uint32_t kReplacement = 0xFFFDu;

    void reset() noexcept {
        cp_ = 0;
        remaining_ = 0;
        min_cp_ = 0;
    }

    // Feed a single byte. If a codepoint is emitted, returns true and writes it to `out_cp`.
    // Note: on truncated sequence followed by a valid lead byte, emits U+FFFD and sets
    // `reprocess = true` so the caller feeds the current byte again.
    [[nodiscard]] bool feed(uint8_t byte, uint32_t& out_cp, bool& reprocess) noexcept {
        reprocess = false;

        if (remaining_ == 0) {
            if (byte < 0x80) {
                out_cp = byte;
                return true;
            }
            if ((byte & 0xE0) == 0xC0) {
                cp_ = byte & 0x1Fu;
                remaining_ = 1;
                min_cp_ = 0x80u;
                return false;
            }
            if ((byte & 0xF0) == 0xE0) {
                cp_ = byte & 0x0Fu;
                remaining_ = 2;
                min_cp_ = 0x800u;
                return false;
            }
            if ((byte & 0xF8) == 0xF0 && byte <= 0xF4) {
                cp_ = byte & 0x07u;
                remaining_ = 3;
                min_cp_ = 0x10000u;
                return false;
            }
            out_cp = kReplacement;
            return true;
        }

        // Expecting continuation byte 10xxxxxx
        if ((byte & 0xC0) != 0x80) {
            reset();
            out_cp = kReplacement;
            reprocess = true;
            return true;
        }

        cp_ = (cp_ << 6) | (byte & 0x3Fu);
        --remaining_;

        if (remaining_ == 0) {
            uint32_t result = cp_;
            uint32_t min_allowed = min_cp_;
            reset();

            // Reject overlong encodings, UTF-16 surrogates, and > U+10FFFF
            if (result < min_allowed || result > 0x10FFFFu ||
                (result >= 0xD800u && result <= 0xDFFFu)) {
                out_cp = kReplacement;
            } else {
                out_cp = result;
            }
            return true;
        }
        return false;
    }

    [[nodiscard]] bool in_sequence() const noexcept {
        return remaining_ > 0;
    }

private:
    uint32_t cp_ = 0;
    uint8_t remaining_ = 0;
    uint32_t min_cp_ = 0;
};

// Fast East Asian wide character width check (1 or 2 cells, 0 for combining marks)
[[nodiscard]] inline uint8_t codepoint_width(uint32_t cp) noexcept {
    if (cp == 0) return 0;
    if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) return 0;
    // Combining Diacritical Marks & Variation Selectors
    if ((cp >= 0x0300 && cp <= 0x036F) ||
        (cp >= 0x1AB0 && cp <= 0x1AFF) ||
        (cp >= 0x1DC0 && cp <= 0x1DFF) ||
        (cp >= 0x20D0 && cp <= 0x20FF) ||
        (cp >= 0xFE00 && cp <= 0xFE0F) ||
        (cp >= 0xFE20 && cp <= 0xFE2F) ||
        cp == 0x200B || cp == 0x200C || cp == 0x200D || cp == 0xFEFF) {
        return 0;
    }
    // Common wide ranges (CJK, Hangul, Fullwidth, Emoji)
    if (cp >= 0x1100 &&
        (cp <= 0x115F ||
         cp == 0x2329 || cp == 0x232A ||
         (cp >= 0x2E80 && cp <= 0xA4CF && cp != 0x303F) ||
         (cp >= 0xAC00 && cp <= 0xD7A3) ||
         (cp >= 0xF900 && cp <= 0xFAFF) ||
         (cp >= 0xFE10 && cp <= 0xFE19) ||
         (cp >= 0xFE30 && cp <= 0xFE6F) ||
         (cp >= 0xFF00 && cp <= 0xFF60) ||
         (cp >= 0xFFE0 && cp <= 0xFFE6) ||
         (cp >= 0x1F300 && cp <= 0x1FAFF) ||
         (cp >= 0x20000 && cp <= 0x2FFFD) ||
         (cp >= 0x30000 && cp <= 0x3FFFD))) {
        return 2;
    }
    return 1;
}

inline void append_utf8(std::string& dst, uint32_t cp) {
    if (cp < 0x80) {
        dst.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        dst.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        dst.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        dst.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        dst.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        dst.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        dst.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        dst.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        dst.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        dst.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

} // namespace zt
