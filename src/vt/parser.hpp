#pragma once

#include "core/utf8.hpp"
#include "vt/buffer.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace zt {

// High-performance zero-allocation VT500 / xterm-256color / TrueColor state-machine parser.
class VtParser {
public:
    explicit VtParser(TerminalBuffer& buffer);

    void feed(std::string_view data);
    void reset() noexcept;

    // Called when the terminal must send a response back to the SSH host (e.g. DSR, DA1)
    std::function<void(std::string_view)> on_reply;

private:
    enum class State : uint8_t {
        Ground,
        Escape,
        EscapeIntermediate,
        CsiEntry,
        CsiParam,
        CsiIntermediate,
        CsiIgnore,
        OscString,
        OscEsc,
        DcsIgnore,
        SosPmApcString,
        SosPmApcEsc,
    };

    static constexpr size_t kMaxParams = 16;
    static constexpr size_t kMaxIntermediates = 4;
    static constexpr size_t kMaxOscLen = 4096;

    void process_byte(uint8_t b);
    void execute_c0(uint8_t b);
    void esc_dispatch(uint8_t final_byte);
    void csi_dispatch(uint8_t final_byte);
    void osc_dispatch();
    void handle_sgr();
    void handle_dec_private_mode(bool set);
    void handle_ansi_mode(bool set);

    void clear_params() noexcept;
    [[nodiscard]] int param_or(size_t idx, int def) const noexcept;

    TerminalBuffer& buf_;
    State state_ = State::Ground;
    Utf8Decoder utf8_;

    std::array<int, kMaxParams> params_{};
    size_t param_count_ = 0;
    bool cur_param_has_digits_ = false;

    uint8_t private_marker_ = 0; // '?', '>', '=', '<'
    std::array<uint8_t, kMaxIntermediates> intermediates_{};
    size_t intermediate_count_ = 0;

    std::string osc_buf_;
};

} // namespace zt
