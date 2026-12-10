#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace zt::ssh {

// SSH-2 Message Numbers (RFC 4250 - 4254, RFC 8308)
namespace Msg {
inline constexpr uint8_t Disconnect             = 1;
inline constexpr uint8_t Ignore                 = 2;
inline constexpr uint8_t Unimplemented          = 3;
inline constexpr uint8_t Debug                  = 4;
inline constexpr uint8_t ServiceRequest         = 5;
inline constexpr uint8_t ServiceAccept          = 6;
inline constexpr uint8_t ExtInfo                = 7;
inline constexpr uint8_t KexInit                = 20;
inline constexpr uint8_t NewKeys                = 21;
inline constexpr uint8_t KexEcdhInit            = 30;
inline constexpr uint8_t KexEcdhReply           = 31;
inline constexpr uint8_t UserauthRequest        = 50;
inline constexpr uint8_t UserauthFailure        = 51;
inline constexpr uint8_t UserauthSuccess        = 52;
inline constexpr uint8_t UserauthBanner         = 53;
inline constexpr uint8_t UserauthPkOk           = 60;
inline constexpr uint8_t UserauthInfoRequest    = 60;
inline constexpr uint8_t UserauthInfoResponse   = 61;
inline constexpr uint8_t GlobalRequest          = 80;
inline constexpr uint8_t RequestSuccess         = 81;
inline constexpr uint8_t RequestFailure         = 82;
inline constexpr uint8_t ChannelOpen            = 90;
inline constexpr uint8_t ChannelOpenConfirm     = 91;
inline constexpr uint8_t ChannelOpenFailure     = 92;
inline constexpr uint8_t ChannelWindowAdjust    = 93;
inline constexpr uint8_t ChannelData            = 94;
inline constexpr uint8_t ChannelExtendedData    = 95;
inline constexpr uint8_t ChannelEof             = 96;
inline constexpr uint8_t ChannelClose           = 97;
inline constexpr uint8_t ChannelRequest         = 98;
inline constexpr uint8_t ChannelSuccess         = 99;
inline constexpr uint8_t ChannelFailure         = 100;
inline constexpr uint8_t Ping                   = 192; // OpenSSH ping@openssh.com
inline constexpr uint8_t Pong                   = 193; // OpenSSH ping@openssh.com
} // namespace Msg

class WireWriter {
public:
    explicit WireWriter(size_t reserve_bytes = 128) {
        buf_.reserve(reserve_bytes);
    }

    void write_byte(uint8_t b) { buf_.push_back(b); }
    void write_bool(bool b) { buf_.push_back(b ? 1 : 0); }

    void write_u32(uint32_t v) {
        buf_.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
        buf_.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
        buf_.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
        buf_.push_back(static_cast<uint8_t>(v & 0xFF));
    }

    void write_u64(uint64_t v) {
        write_u32(static_cast<uint32_t>(v >> 32));
        write_u32(static_cast<uint32_t>(v & 0xFFFFFFFFu));
    }

    void write_raw(std::span<const uint8_t> bytes) {
        buf_.insert(buf_.end(), bytes.begin(), bytes.end());
    }

    void write_bytes(std::span<const uint8_t> bytes) {
        write_u32(static_cast<uint32_t>(bytes.size()));
        write_raw(bytes);
    }

    void write_string(std::string_view s) {
        write_u32(static_cast<uint32_t>(s.size()));
        const auto* p = reinterpret_cast<const uint8_t*>(s.data());
        buf_.insert(buf_.end(), p, p + s.size());
    }

    // RFC 4251 Section 5 positive unsigned mpint encoding
    void write_mpint_unsigned(std::span<const uint8_t> be_bytes) {
        size_t i = 0;
        while (i < be_bytes.size() && be_bytes[i] == 0) ++i;
        if (i == be_bytes.size()) {
            write_u32(0);
            return;
        }
        const bool need_zero = (be_bytes[i] & 0x80u) != 0;
        const size_t len = (be_bytes.size() - i) + (need_zero ? 1 : 0);
        write_u32(static_cast<uint32_t>(len));
        if (need_zero) buf_.push_back(0);
        write_raw(be_bytes.subspan(i));
    }

    [[nodiscard]] const std::vector<uint8_t>& data() const noexcept { return buf_; }
    [[nodiscard]] std::vector<uint8_t>& mutable_data() noexcept { return buf_; }
    [[nodiscard]] std::span<const uint8_t> span() const noexcept { return buf_; }

private:
    std::vector<uint8_t> buf_;
};

class WireReader {
public:
    explicit WireReader(std::span<const uint8_t> data) : data_(data) {}

    [[nodiscard]] size_t remaining() const noexcept { return data_.size() - pos_; }
    [[nodiscard]] size_t position() const noexcept { return pos_; }

    bool read_byte(uint8_t& out) noexcept {
        if (pos_ >= data_.size()) return false;
        out = data_[pos_++];
        return true;
    }

    bool read_bool(bool& out) noexcept {
        uint8_t b = 0;
        if (!read_byte(b)) return false;
        out = (b != 0);
        return true;
    }

    bool read_u32(uint32_t& out) noexcept {
        if (pos_ + 4 > data_.size()) return false;
        out = (static_cast<uint32_t>(data_[pos_]) << 24) |
              (static_cast<uint32_t>(data_[pos_ + 1]) << 16) |
              (static_cast<uint32_t>(data_[pos_ + 2]) << 8) |
              static_cast<uint32_t>(data_[pos_ + 3]);
        pos_ += 4;
        return true;
    }

    bool read_u64(uint64_t& out) noexcept {
        uint32_t hi = 0, lo = 0;
        if (!read_u32(hi) || !read_u32(lo)) return false;
        out = (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
        return true;
    }

    bool read_raw(size_t n, std::span<const uint8_t>& out) noexcept {
        if (pos_ + n > data_.size()) return false;
        out = data_.subspan(pos_, n);
        pos_ += n;
        return true;
    }

    bool read_bytes(std::span<const uint8_t>& out) noexcept {
        uint32_t len = 0;
        if (!read_u32(len) || pos_ + len > data_.size()) return false;
        out = data_.subspan(pos_, len);
        pos_ += len;
        return true;
    }

    bool read_string(std::string& out) {
        std::span<const uint8_t> s;
        if (!read_bytes(s)) return false;
        out.assign(reinterpret_cast<const char*>(s.data()), s.size());
        return true;
    }

    bool read_string_view(std::string_view& out) noexcept {
        std::span<const uint8_t> s;
        if (!read_bytes(s)) return false;
        out = std::string_view(reinterpret_cast<const char*>(s.data()), s.size());
        return true;
    }

private:
    std::span<const uint8_t> data_;
    size_t pos_ = 0;
};

} // namespace zt::ssh
