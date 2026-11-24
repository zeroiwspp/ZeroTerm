#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace zt {

struct Color {
    uint8_t r = 0;
    uint8_t g = 0;
    uint8_t b = 0;
    uint8_t a = 255;

    constexpr bool operator==(const Color&) const = default;

    [[nodiscard]] constexpr uint32_t pack() const noexcept {
        return (static_cast<uint32_t>(a) << 24) |
               (static_cast<uint32_t>(b) << 16) |
               (static_cast<uint32_t>(g) << 8) |
               static_cast<uint32_t>(r);
    }

    [[nodiscard]] static constexpr Color unpack(uint32_t v) noexcept {
        return Color{
            static_cast<uint8_t>(v & 0xFF),
            static_cast<uint8_t>((v >> 8) & 0xFF),
            static_cast<uint8_t>((v >> 16) & 0xFF),
            static_cast<uint8_t>((v >> 24) & 0xFF),
        };
    }

    // Parse "#RRGGBB" or "#RRGGBBAA"
    [[nodiscard]] static bool from_hex(std::string_view hex, Color& out) noexcept {
        if (!hex.empty() && hex.front() == '#') {
            hex.remove_prefix(1);
        }
        if (hex.size() != 6 && hex.size() != 8) {
            return false;
        }
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        auto byte = [&](size_t i) -> int {
            int hi = nibble(hex[i]);
            int lo = nibble(hex[i + 1]);
            if (hi < 0 || lo < 0) return -1;
            return (hi << 4) | lo;
        };
        int r_v = byte(0), g_v = byte(2), b_v = byte(4);
        int a_v = (hex.size() == 8) ? byte(6) : 255;
        if (r_v < 0 || g_v < 0 || b_v < 0 || a_v < 0) {
            return false;
        }
        out = Color{
            static_cast<uint8_t>(r_v),
            static_cast<uint8_t>(g_v),
            static_cast<uint8_t>(b_v),
            static_cast<uint8_t>(a_v),
        };
        return true;
    }
};

// Packed color encoding in Cell::fg / Cell::bg:
//   High byte (bits 24..31):
//     0x00 = default terminal foreground / background
//     0x01 = indexed 0..255 palette color (low byte = index)
//     0x02 = 24-bit TrueColor RGB (bits 0..7=R, 8..15=G, 16..23=B)
struct PackedColor {
    static constexpr uint32_t kDefault = 0x00000000u;
    static constexpr uint32_t kTagMask = 0xFF000000u;
    static constexpr uint32_t kTagIndexed = 0x01000000u;
    static constexpr uint32_t kTagRgb = 0x02000000u;

    [[nodiscard]] static constexpr uint32_t indexed(uint8_t idx) noexcept {
        return kTagIndexed | static_cast<uint32_t>(idx);
    }

    [[nodiscard]] static constexpr uint32_t rgb(uint8_t r, uint8_t g, uint8_t b) noexcept {
        return kTagRgb | (static_cast<uint32_t>(b) << 16) |
               (static_cast<uint32_t>(g) << 8) | static_cast<uint32_t>(r);
    }

    [[nodiscard]] static constexpr bool is_default(uint32_t v) noexcept {
        return (v & kTagMask) == 0;
    }

    [[nodiscard]] static constexpr bool is_indexed(uint32_t v) noexcept {
        return (v & kTagMask) == kTagIndexed;
    }

    [[nodiscard]] static constexpr bool is_rgb(uint32_t v) noexcept {
        return (v & kTagMask) == kTagRgb;
    }

    [[nodiscard]] static constexpr uint8_t index(uint32_t v) noexcept {
        return static_cast<uint8_t>(v & 0xFFu);
    }

    [[nodiscard]] static constexpr Color to_rgb(uint32_t v) noexcept {
        return Color{
            static_cast<uint8_t>(v & 0xFFu),
            static_cast<uint8_t>((v >> 8) & 0xFFu),
            static_cast<uint8_t>((v >> 16) & 0xFFu),
            255,
        };
    }
};

namespace CellAttr {
inline constexpr uint16_t None          = 0;
inline constexpr uint16_t Bold          = 1u << 0;
inline constexpr uint16_t Dim           = 1u << 1;
inline constexpr uint16_t Italic        = 1u << 2;
inline constexpr uint16_t Underline     = 1u << 3;
inline constexpr uint16_t Blink         = 1u << 4;
inline constexpr uint16_t Inverse       = 1u << 5;
inline constexpr uint16_t Hidden        = 1u << 6;
inline constexpr uint16_t Strikethrough = 1u << 7;
inline constexpr uint16_t WideLead      = 1u << 8;
inline constexpr uint16_t WideTrail     = 1u << 9;
} // namespace CellAttr

// Cache-line friendly 16-byte terminal cell (4 cells per 64B cache line)
struct alignas(4) Cell {
    uint32_t codepoint = ' ';
    uint32_t fg = PackedColor::kDefault;
    uint32_t bg = PackedColor::kDefault;
    uint16_t attrs = CellAttr::None;
    uint16_t reserved = 0;

    constexpr bool operator==(const Cell&) const = default;
};

static_assert(sizeof(Cell) == 16, "Cell must be exactly 16 bytes for cache efficiency");

enum class CursorStyle : uint8_t {
    Block = 0,
    Beam = 1,
    Underline = 2,
};

enum class MouseTracking : uint8_t {
    None = 0,
    X10 = 1,          // ?9
    Normal = 2,       // ?1000
    ButtonEvent = 3,  // ?1002
    AnyEvent = 4,     // ?1003
};

struct ColorPalette {
    Color background{0x0D, 0x11, 0x17, 0xFF};
    Color foreground{0xE6, 0xED, 0xF3, 0xFF};
    Color cursor{0x58, 0xA6, 0xFF, 0xFF};
    Color selection_bg{0x26, 0x4F, 0x78, 0xFF};
    Color tab_bar_bg{0x16, 0x1B, 0x22, 0xFF};
    Color tab_active_bg{0x0D, 0x11, 0x17, 0xFF};
    Color tab_active_fg{0xE6, 0xED, 0xF3, 0xFF};
    Color tab_inactive_fg{0x8B, 0x94, 0x9E, 0xFF};
    Color accent{0x58, 0xA6, 0xFF, 0xFF};

    std::array<Color, 16> ansi{{
        {0x48, 0x4F, 0x58, 0xFF}, {0xFF, 0x7B, 0x72, 0xFF}, {0x3F, 0xB9, 0x50, 0xFF}, {0xD2, 0x99, 0x22, 0xFF},
        {0x58, 0xA6, 0xFF, 0xFF}, {0xBC, 0x8C, 0xFF, 0xFF}, {0x39, 0xC5, 0xCF, 0xFF}, {0xB1, 0xBA, 0xC4, 0xFF},
        {0x6E, 0x76, 0x81, 0xFF}, {0xFF, 0xA1, 0x98, 0xFF}, {0x56, 0xD3, 0x64, 0xFF}, {0xE3, 0xB3, 0x41, 0xFF},
        {0x79, 0xC0, 0xFF, 0xFF}, {0xD2, 0xA8, 0xFF, 0xFF}, {0x56, 0xD4, 0xDD, 0xFF}, {0xF0, 0xF6, 0xFC, 0xFF},
    }};

    [[nodiscard]] Color resolve(uint32_t packed, bool is_fg) const noexcept {
        if (PackedColor::is_default(packed)) {
            return is_fg ? foreground : background;
        }
        if (PackedColor::is_rgb(packed)) {
            return PackedColor::to_rgb(packed);
        }
        const uint8_t idx = PackedColor::index(packed);
        if (idx < 16) {
            return ansi[idx];
        }
        if (idx < 232) {
            // 6x6x6 xterm color cube
            const uint8_t c = static_cast<uint8_t>(idx - 16);
            const uint8_t r = static_cast<uint8_t>(c / 36);
            const uint8_t g = static_cast<uint8_t>((c / 6) % 6);
            const uint8_t b = static_cast<uint8_t>(c % 6);
            auto level = [](uint8_t v) -> uint8_t { return v == 0 ? 0 : static_cast<uint8_t>(55 + v * 40); };
            return Color{level(r), level(g), level(b), 255};
        }
        // 24-step grayscale ramp (232..255)
        const uint8_t gray = static_cast<uint8_t>(8 + (idx - 232) * 10);
        return Color{gray, gray, gray, 255};
    }
};

} // namespace zt
