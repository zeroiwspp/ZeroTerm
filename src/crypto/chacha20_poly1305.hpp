#pragma once

#include <array>
#include <cstdint>
#include <span>

namespace zt::crypto {

// RFC 8439 ChaCha20 XOR stream cipher (32-byte key, 12-byte nonce, 32-bit block counter).
void chacha20_xor(
    std::span<const uint8_t, 32> key,
    uint32_t counter,
    std::span<const uint8_t, 12> nonce,
    std::span<const uint8_t> in,
    std::span<uint8_t> out) noexcept;

// RFC 8439 Poly1305 one-time MAC (32-byte one-time key -> 16-byte tag).
[[nodiscard]] std::array<uint8_t, 16> poly1305_mac(
    std::span<const uint8_t, 32> otk,
    std::span<const uint8_t> msg) noexcept;

// OpenSSH chacha20-poly1305@openssh.com packet cipher (64-byte key = K1 || K2).
class OpenSshChaCha20Poly1305 {
public:
    OpenSshChaCha20Poly1305() = default;
    ~OpenSshChaCha20Poly1305();

    void init(std::span<const uint8_t, 64> key) noexcept;
    void reset() noexcept;

    // Encrypt 4-byte packet length (big-endian) with K2.
    void crypt_length(uint32_t seqnr, std::span<const uint8_t, 4> in, std::span<uint8_t, 4> out) const noexcept;

    // Encrypt payload (already padded) and emit enc_len[4] + enc_payload + tag[16].
    void encrypt_packet(
        uint32_t seqnr,
        std::span<const uint8_t, 4> plain_len_be,
        std::span<const uint8_t> plain_payload,
        std::span<uint8_t, 4> enc_len_out,
        std::span<uint8_t> enc_payload_out,
        std::span<uint8_t, 16> tag_out) const noexcept;

    // Verify Poly1305 tag over enc_len || enc_payload BEFORE decrypting payload.
    [[nodiscard]] bool decrypt_packet(
        uint32_t seqnr,
        std::span<const uint8_t, 4> enc_len,
        std::span<const uint8_t> enc_payload,
        std::span<const uint8_t, 16> tag,
        std::span<uint8_t> plain_payload_out) const noexcept;

private:
    static std::array<uint8_t, 12> make_nonce(uint32_t seqnr) noexcept;

    std::array<uint8_t, 32> k1_{}; // payload + Poly1305 OTK
    std::array<uint8_t, 32> k2_{}; // 4-byte packet length encryption
    bool initialized_ = false;
};

} // namespace zt::crypto
