#pragma once

#include <array>
#include <cstdint>
#include <span>

namespace zt::crypto {

// X25519 (RFC 7748) Diffie-Hellman key agreement over Curve25519.
// Constant-time implementation with zero external dependencies.
[[nodiscard]] bool x25519_scalarmult(
    std::span<uint8_t, 32> shared_out,
    std::span<const uint8_t, 32> scalar,
    std::span<const uint8_t, 32> peer_public) noexcept;

void x25519_public_key(
    std::span<uint8_t, 32> pub_out,
    std::span<const uint8_t, 32> priv_scalar) noexcept;

// Ed25519 (RFC 8032) digital signatures over Edwards25519 (uses Windows CNG SHA-512).
void ed25519_public_key(
    std::span<uint8_t, 32> pub_out,
    std::span<const uint8_t, 32> seed);

void ed25519_sign(
    std::span<uint8_t, 64> sig_out,
    std::span<const uint8_t> message,
    std::span<const uint8_t, 32> seed,
    std::span<const uint8_t, 32> pub_key);

[[nodiscard]] bool ed25519_verify(
    std::span<const uint8_t, 64> sig,
    std::span<const uint8_t> message,
    std::span<const uint8_t, 32> pub_key);

} // namespace zt::crypto
