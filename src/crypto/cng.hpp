#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace zt::crypto {

// Wipe sensitive memory in a way the optimizer cannot elide.
void secure_wipe(void* ptr, size_t len) noexcept;

// Constant-time byte slice comparison (returns false immediately only if sizes differ).
[[nodiscard]] bool constant_time_equal(
    std::span<const uint8_t> a,
    std::span<const uint8_t> b) noexcept;

// Cryptographically secure random bytes via Windows CNG BCryptGenRandom.
[[nodiscard]] bool random_bytes(std::span<uint8_t> out) noexcept;

// One-shot hashes via Windows CNG.
[[nodiscard]] std::array<uint8_t, 32> sha256(std::span<const uint8_t> data);
[[nodiscard]] std::array<uint8_t, 64> sha512(std::span<const uint8_t> data);

// Streaming SHA-256 hasher (RAII over BCRYPT_HASH_HANDLE).
class Sha256 {
public:
    Sha256();
    ~Sha256();
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    bool update(std::span<const uint8_t> data) noexcept;
    [[nodiscard]] std::array<uint8_t, 32> finalize() noexcept;

private:
    void* handle_ = nullptr;
};

// Streaming SHA-512 hasher (RAII over BCRYPT_HASH_HANDLE).
class Sha512 {
public:
    Sha512();
    ~Sha512();
    Sha512(const Sha512&) = delete;
    Sha512& operator=(const Sha512&) = delete;

    bool update(std::span<const uint8_t> data) noexcept;
    [[nodiscard]] std::array<uint8_t, 64> finalize() noexcept;

private:
    void* handle_ = nullptr;
};

// HMAC via Windows CNG.
[[nodiscard]] std::array<uint8_t, 20> hmac_sha1(
    std::span<const uint8_t> key,
    std::span<const uint8_t> data);

[[nodiscard]] std::array<uint8_t, 32> hmac_sha256(
    std::span<const uint8_t> key,
    std::span<const uint8_t> data);

[[nodiscard]] std::array<uint8_t, 64> hmac_sha512(
    std::span<const uint8_t> key,
    std::span<const uint8_t> data);

// AES-256-CTR (RFC 4344) implemented over Windows CNG AES-ECB block primitive.
class Aes256Ctr {
public:
    Aes256Ctr() = default;
    ~Aes256Ctr();
    Aes256Ctr(const Aes256Ctr&) = delete;
    Aes256Ctr& operator=(const Aes256Ctr&) = delete;

    [[nodiscard]] bool init(std::span<const uint8_t, 32> key, std::span<const uint8_t, 16> iv) noexcept;
    bool process(std::span<const uint8_t> in, std::span<uint8_t> out) noexcept;
    void reset() noexcept;

private:
    bool next_block() noexcept;
    void* key_handle_ = nullptr;
    std::array<uint8_t, 16> counter_{};
    std::array<uint8_t, 16> keystream_{};
    size_t ks_pos_ = 16;
};

// AES-256-CBC decryption (for encrypted OpenSSH private keys) via Windows CNG.
[[nodiscard]] bool aes256_cbc_decrypt(
    std::span<const uint8_t, 32> key,
    std::span<const uint8_t, 16> iv,
    std::span<const uint8_t> ciphertext,
    std::span<uint8_t> plaintext) noexcept;

// AES-256-GCM (aes256-gcm@openssh.com) via Windows CNG.
class Aes256Gcm {
public:
    Aes256Gcm() = default;
    ~Aes256Gcm();
    Aes256Gcm(const Aes256Gcm&) = delete;
    Aes256Gcm& operator=(const Aes256Gcm&) = delete;

    [[nodiscard]] bool init(std::span<const uint8_t, 32> key) noexcept;
    [[nodiscard]] bool encrypt(
        std::span<const uint8_t, 12> nonce,
        std::span<const uint8_t> aad,
        std::span<const uint8_t> plaintext,
        std::span<uint8_t> ciphertext,
        std::span<uint8_t, 16> tag_out) noexcept;

    [[nodiscard]] bool decrypt(
        std::span<const uint8_t, 12> nonce,
        std::span<const uint8_t> aad,
        std::span<const uint8_t> ciphertext,
        std::span<const uint8_t, 16> tag,
        std::span<uint8_t> plaintext) noexcept;

    void reset() noexcept;

private:
    void* key_handle_ = nullptr;
};

// Asymmetric host-key signature verification & client-key signing via Windows CNG (RSA & ECDSA-P256).
[[nodiscard]] bool rsa_verify_pkcs1(
    std::span<const uint8_t> modulus_be,
    std::span<const uint8_t> exponent_be,
    std::span<const uint8_t> message,
    std::span<const uint8_t> signature_be,
    bool use_sha512) noexcept;

[[nodiscard]] std::optional<std::vector<uint8_t>> rsa_sign_pkcs1(
    std::span<const uint8_t> modulus_be,
    std::span<const uint8_t> exponent_be,
    std::span<const uint8_t> prime1_be,
    std::span<const uint8_t> prime2_be,
    std::span<const uint8_t> message,
    bool use_sha512) noexcept;

[[nodiscard]] bool ecdsa_p256_verify(
    std::span<const uint8_t, 32> qx_be,
    std::span<const uint8_t, 32> qy_be,
    std::span<const uint8_t> message,
    std::span<const uint8_t, 32> r_be,
    std::span<const uint8_t, 32> s_be) noexcept;

[[nodiscard]] std::optional<std::array<uint8_t, 64>> ecdsa_p256_sign(
    std::span<const uint8_t, 32> qx_be,
    std::span<const uint8_t, 32> qy_be,
    std::span<const uint8_t, 32> d_be,
    std::span<const uint8_t> message) noexcept;

// RFC 4648 Base64 helpers
[[nodiscard]] std::string base64_encode(std::span<const uint8_t> data, bool pad = true);
[[nodiscard]] std::optional<std::vector<uint8_t>> base64_decode(std::string_view text);

} // namespace zt::crypto
