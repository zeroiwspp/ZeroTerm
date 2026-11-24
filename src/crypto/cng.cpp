#include "crypto/cng.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstring>

namespace zt::crypto {

namespace {

// Cached algorithm provider handles (thread-safe via C++11 static init, valid for process lifetime).
struct AlgProvider {
    BCRYPT_ALG_HANDLE handle = nullptr;
    AlgProvider(LPCWSTR alg, ULONG flags = 0) {
        (void)BCryptOpenAlgorithmProvider(&handle, alg, nullptr, flags);
    }
    ~AlgProvider() {
        if (handle) BCryptCloseAlgorithmProvider(handle, 0);
    }
};

BCRYPT_ALG_HANDLE alg_sha256() {
    static AlgProvider p(BCRYPT_SHA256_ALGORITHM);
    return p.handle;
}

BCRYPT_ALG_HANDLE alg_sha512() {
    static AlgProvider p(BCRYPT_SHA512_ALGORITHM);
    return p.handle;
}

BCRYPT_ALG_HANDLE alg_hmac_sha1() {
    static AlgProvider p(BCRYPT_SHA1_ALGORITHM, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    return p.handle;
}

BCRYPT_ALG_HANDLE alg_hmac_sha256() {
    static AlgProvider p(BCRYPT_SHA256_ALGORITHM, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    return p.handle;
}

BCRYPT_ALG_HANDLE alg_hmac_sha512() {
    static AlgProvider p(BCRYPT_SHA512_ALGORITHM, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    return p.handle;
}

BCRYPT_ALG_HANDLE alg_aes_ecb() {
    static struct AesEcb {
        BCRYPT_ALG_HANDLE handle = nullptr;
        AesEcb() {
            if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&handle, BCRYPT_AES_ALGORITHM, nullptr, 0))) {
                (void)BCryptSetProperty(
                    handle, BCRYPT_CHAINING_MODE,
                    reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_ECB)),
                    sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
            }
        }
        ~AesEcb() {
            if (handle) BCryptCloseAlgorithmProvider(handle, 0);
        }
    } p;
    return p.handle;
}

BCRYPT_ALG_HANDLE alg_aes_cbc() {
    static struct AesCbc {
        BCRYPT_ALG_HANDLE handle = nullptr;
        AesCbc() {
            if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&handle, BCRYPT_AES_ALGORITHM, nullptr, 0))) {
                (void)BCryptSetProperty(
                    handle, BCRYPT_CHAINING_MODE,
                    reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_CBC)),
                    sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
            }
        }
        ~AesCbc() {
            if (handle) BCryptCloseAlgorithmProvider(handle, 0);
        }
    } p;
    return p.handle;
}

BCRYPT_ALG_HANDLE alg_aes_gcm() {
    static struct AesGcm {
        BCRYPT_ALG_HANDLE handle = nullptr;
        AesGcm() {
            if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&handle, BCRYPT_AES_ALGORITHM, nullptr, 0))) {
                (void)BCryptSetProperty(
                    handle, BCRYPT_CHAINING_MODE,
                    reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                    sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
            }
        }
        ~AesGcm() {
            if (handle) BCryptCloseAlgorithmProvider(handle, 0);
        }
    } p;
    return p.handle;
}

BCRYPT_ALG_HANDLE alg_rsa() {
    static AlgProvider p(BCRYPT_RSA_ALGORITHM);
    return p.handle;
}

BCRYPT_ALG_HANDLE alg_ecdsa_p256() {
    static AlgProvider p(BCRYPT_ECDSA_P256_ALGORITHM);
    return p.handle;
}

template <size_t N>
std::array<uint8_t, N> compute_hmac(
    BCRYPT_ALG_HANDLE alg,
    std::span<const uint8_t> key,
    std::span<const uint8_t> data) {
    std::array<uint8_t, N> out{};
    if (!alg) return out;
    BCRYPT_HASH_HANDLE h = nullptr;
    uint8_t empty = 0;
    PUCHAR key_ptr = key.empty() ? &empty : const_cast<PUCHAR>(key.data());
    if (!BCRYPT_SUCCESS(BCryptCreateHash(
            alg, &h, nullptr, 0, key_ptr, static_cast<ULONG>(key.size()), 0))) {
        return out;
    }
    if (!data.empty()) {
        (void)BCryptHashData(h, const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()), 0);
    }
    (void)BCryptFinishHash(h, out.data(), static_cast<ULONG>(out.size()), 0);
    BCryptDestroyHash(h);
    return out;
}

} // namespace

void secure_wipe(void* ptr, size_t len) noexcept {
    if (ptr && len > 0) {
        SecureZeroMemory(ptr, len);
    }
}

bool constant_time_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
    if (a.size() != b.size()) return false;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff = static_cast<uint8_t>(diff | (a[i] ^ b[i]));
    }
    return diff == 0;
}

bool random_bytes(std::span<uint8_t> out) noexcept {
    if (out.empty()) return true;
    return BCRYPT_SUCCESS(BCryptGenRandom(
        nullptr, out.data(), static_cast<ULONG>(out.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

Sha256::Sha256() {
    BCRYPT_HASH_HANDLE h = nullptr;
    if (alg_sha256() && BCRYPT_SUCCESS(BCryptCreateHash(alg_sha256(), &h, nullptr, 0, nullptr, 0, 0))) {
        handle_ = h;
    }
}

Sha256::~Sha256() {
    if (handle_) {
        BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(handle_));
        handle_ = nullptr;
    }
}

bool Sha256::update(std::span<const uint8_t> data) noexcept {
    if (!handle_) return false;
    if (data.empty()) return true;
    return BCRYPT_SUCCESS(BCryptHashData(
        static_cast<BCRYPT_HASH_HANDLE>(handle_),
        const_cast<PUCHAR>(data.data()),
        static_cast<ULONG>(data.size()), 0));
}

std::array<uint8_t, 32> Sha256::finalize() noexcept {
    std::array<uint8_t, 32> out{};
    if (!handle_) return out;
    (void)BCryptFinishHash(
        static_cast<BCRYPT_HASH_HANDLE>(handle_),
        out.data(), static_cast<ULONG>(out.size()), 0);
    BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(handle_));
    handle_ = nullptr;
    return out;
}

Sha512::Sha512() {
    BCRYPT_HASH_HANDLE h = nullptr;
    if (alg_sha512() && BCRYPT_SUCCESS(BCryptCreateHash(alg_sha512(), &h, nullptr, 0, nullptr, 0, 0))) {
        handle_ = h;
    }
}

Sha512::~Sha512() {
    if (handle_) {
        BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(handle_));
        handle_ = nullptr;
    }
}

bool Sha512::update(std::span<const uint8_t> data) noexcept {
    if (!handle_) return false;
    if (data.empty()) return true;
    return BCRYPT_SUCCESS(BCryptHashData(
        static_cast<BCRYPT_HASH_HANDLE>(handle_),
        const_cast<PUCHAR>(data.data()),
        static_cast<ULONG>(data.size()), 0));
}

std::array<uint8_t, 64> Sha512::finalize() noexcept {
    std::array<uint8_t, 64> out{};
    if (!handle_) return out;
    (void)BCryptFinishHash(
        static_cast<BCRYPT_HASH_HANDLE>(handle_),
        out.data(), static_cast<ULONG>(out.size()), 0);
    BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(handle_));
    handle_ = nullptr;
    return out;
}

std::array<uint8_t, 32> sha256(std::span<const uint8_t> data) {
    Sha256 h;
    h.update(data);
    return h.finalize();
}

std::array<uint8_t, 64> sha512(std::span<const uint8_t> data) {
    Sha512 h;
    h.update(data);
    return h.finalize();
}

std::array<uint8_t, 20> hmac_sha1(std::span<const uint8_t> key, std::span<const uint8_t> data) {
    return compute_hmac<20>(alg_hmac_sha1(), key, data);
}

std::array<uint8_t, 32> hmac_sha256(std::span<const uint8_t> key, std::span<const uint8_t> data) {
    return compute_hmac<32>(alg_hmac_sha256(), key, data);
}

std::array<uint8_t, 64> hmac_sha512(std::span<const uint8_t> key, std::span<const uint8_t> data) {
    return compute_hmac<64>(alg_hmac_sha512(), key, data);
}

Aes256Ctr::~Aes256Ctr() {
    reset();
}

void Aes256Ctr::reset() noexcept {
    if (key_handle_) {
        BCryptDestroyKey(static_cast<BCRYPT_KEY_HANDLE>(key_handle_));
        key_handle_ = nullptr;
    }
    secure_wipe(counter_.data(), counter_.size());
    secure_wipe(keystream_.data(), keystream_.size());
    ks_pos_ = 16;
}

bool Aes256Ctr::init(std::span<const uint8_t, 32> key, std::span<const uint8_t, 16> iv) noexcept {
    reset();
    BCRYPT_ALG_HANDLE alg = alg_aes_ecb();
    if (!alg) return false;
    BCRYPT_KEY_HANDLE kh = nullptr;
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(
            alg, &kh, nullptr, 0, const_cast<PUCHAR>(key.data()), 32, 0))) {
        return false;
    }
    key_handle_ = kh;
    std::memcpy(counter_.data(), iv.data(), 16);
    ks_pos_ = 16;
    return true;
}

bool Aes256Ctr::next_block() noexcept {
    if (!key_handle_) return false;
    ULONG out_len = 0;
    if (!BCRYPT_SUCCESS(BCryptEncrypt(
            static_cast<BCRYPT_KEY_HANDLE>(key_handle_),
            counter_.data(), 16,
            nullptr, nullptr, 0,
            keystream_.data(), 16, &out_len, 0)) || out_len != 16) {
        return false;
    }
    // Increment 128-bit big-endian counter (RFC 4344)
    for (int i = 15; i >= 0; --i) {
        if (++counter_[static_cast<size_t>(i)] != 0) break;
    }
    ks_pos_ = 0;
    return true;
}

bool Aes256Ctr::process(std::span<const uint8_t> in, std::span<uint8_t> out) noexcept {
    if (!key_handle_ || in.size() != out.size()) return false;
    for (size_t i = 0; i < in.size(); ++i) {
        if (ks_pos_ >= 16) {
            if (!next_block()) return false;
        }
        out[i] = static_cast<uint8_t>(in[i] ^ keystream_[ks_pos_++]);
    }
    return true;
}

bool aes256_cbc_decrypt(
    std::span<const uint8_t, 32> key,
    std::span<const uint8_t, 16> iv,
    std::span<const uint8_t> ciphertext,
    std::span<uint8_t> plaintext) noexcept {
    if (ciphertext.size() != plaintext.size() || (ciphertext.size() % 16) != 0) return false;
    BCRYPT_ALG_HANDLE alg = alg_aes_cbc();
    if (!alg) return false;
    BCRYPT_KEY_HANDLE kh = nullptr;
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(
            alg, &kh, nullptr, 0, const_cast<PUCHAR>(key.data()), 32, 0))) {
        return false;
    }
    std::array<uint8_t, 16> iv_copy{};
    std::memcpy(iv_copy.data(), iv.data(), 16);
    ULONG out_len = 0;
    const NTSTATUS st = BCryptDecrypt(
        kh,
        const_cast<PUCHAR>(ciphertext.data()), static_cast<ULONG>(ciphertext.size()),
        nullptr,
        iv_copy.data(), 16,
        plaintext.data(), static_cast<ULONG>(plaintext.size()),
        &out_len, 0);
    BCryptDestroyKey(kh);
    secure_wipe(iv_copy.data(), iv_copy.size());
    return BCRYPT_SUCCESS(st) && out_len == plaintext.size();
}

Aes256Gcm::~Aes256Gcm() {
    reset();
}

void Aes256Gcm::reset() noexcept {
    if (key_handle_) {
        BCryptDestroyKey(static_cast<BCRYPT_KEY_HANDLE>(key_handle_));
        key_handle_ = nullptr;
    }
}

bool Aes256Gcm::init(std::span<const uint8_t, 32> key) noexcept {
    reset();
    BCRYPT_ALG_HANDLE alg = alg_aes_gcm();
    if (!alg) return false;
    BCRYPT_KEY_HANDLE kh = nullptr;
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(
            alg, &kh, nullptr, 0, const_cast<PUCHAR>(key.data()), 32, 0))) {
        return false;
    }
    key_handle_ = kh;
    return true;
}

bool Aes256Gcm::encrypt(
    std::span<const uint8_t, 12> nonce,
    std::span<const uint8_t> aad,
    std::span<const uint8_t> plaintext,
    std::span<uint8_t> ciphertext,
    std::span<uint8_t, 16> tag_out) noexcept {
    if (!key_handle_ || plaintext.size() != ciphertext.size()) return false;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(nonce.data());
    info.cbNonce = 12;
    info.pbAuthData = aad.empty() ? nullptr : const_cast<PUCHAR>(aad.data());
    info.cbAuthData = static_cast<ULONG>(aad.size());
    info.pbTag = tag_out.data();
    info.cbTag = 16;

    uint8_t dummy = 0;
    PUCHAR in_ptr = plaintext.empty() ? &dummy : const_cast<PUCHAR>(plaintext.data());
    PUCHAR out_ptr = ciphertext.empty() ? &dummy : ciphertext.data();
    ULONG out_len = 0;
    return BCRYPT_SUCCESS(BCryptEncrypt(
        static_cast<BCRYPT_KEY_HANDLE>(key_handle_),
        in_ptr, static_cast<ULONG>(plaintext.size()),
        &info, nullptr, 0,
        out_ptr, static_cast<ULONG>(ciphertext.size()),
        &out_len, 0)) && out_len == plaintext.size();
}

bool Aes256Gcm::decrypt(
    std::span<const uint8_t, 12> nonce,
    std::span<const uint8_t> aad,
    std::span<const uint8_t> ciphertext,
    std::span<const uint8_t, 16> tag,
    std::span<uint8_t> plaintext) noexcept {
    if (!key_handle_ || ciphertext.size() != plaintext.size()) return false;
    std::array<uint8_t, 16> tag_copy{};
    std::memcpy(tag_copy.data(), tag.data(), 16);

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(nonce.data());
    info.cbNonce = 12;
    info.pbAuthData = aad.empty() ? nullptr : const_cast<PUCHAR>(aad.data());
    info.cbAuthData = static_cast<ULONG>(aad.size());
    info.pbTag = tag_copy.data();
    info.cbTag = 16;

    uint8_t dummy = 0;
    PUCHAR in_ptr = ciphertext.empty() ? &dummy : const_cast<PUCHAR>(ciphertext.data());
    PUCHAR out_ptr = plaintext.empty() ? &dummy : plaintext.data();
    ULONG out_len = 0;
    const NTSTATUS st = BCryptDecrypt(
        static_cast<BCRYPT_KEY_HANDLE>(key_handle_),
        in_ptr, static_cast<ULONG>(ciphertext.size()),
        &info, nullptr, 0,
        out_ptr, static_cast<ULONG>(plaintext.size()),
        &out_len, 0);
    return BCRYPT_SUCCESS(st) && out_len == plaintext.size();
}

bool rsa_verify_pkcs1(
    std::span<const uint8_t> modulus_be,
    std::span<const uint8_t> exponent_be,
    std::span<const uint8_t> message,
    std::span<const uint8_t> signature_be,
    bool use_sha512) noexcept {
    // Strip leading zero bytes from SSH mpint encoding
    while (!modulus_be.empty() && modulus_be.front() == 0) modulus_be = modulus_be.subspan(1);
    while (!exponent_be.empty() && exponent_be.front() == 0) exponent_be = exponent_be.subspan(1);
    if (modulus_be.empty() || exponent_be.empty()) return false;

    BCRYPT_ALG_HANDLE alg = alg_rsa();
    if (!alg) return false;

    const size_t blob_size = sizeof(BCRYPT_RSAKEY_BLOB) + exponent_be.size() + modulus_be.size();
    std::vector<uint8_t> blob(blob_size, 0);
    auto* hdr = reinterpret_cast<BCRYPT_RSAKEY_BLOB*>(blob.data());
    hdr->Magic = BCRYPT_RSAPUBLIC_MAGIC;
    hdr->BitLength = static_cast<ULONG>(modulus_be.size() * 8);
    hdr->cbPublicExp = static_cast<ULONG>(exponent_be.size());
    hdr->cbModulus = static_cast<ULONG>(modulus_be.size());
    std::memcpy(blob.data() + sizeof(BCRYPT_RSAKEY_BLOB), exponent_be.data(), exponent_be.size());
    std::memcpy(blob.data() + sizeof(BCRYPT_RSAKEY_BLOB) + exponent_be.size(), modulus_be.data(), modulus_be.size());

    BCRYPT_KEY_HANDLE kh = nullptr;
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(
            alg, nullptr, BCRYPT_RSAPUBLIC_BLOB, &kh, blob.data(), static_cast<ULONG>(blob.size()), 0))) {
        return false;
    }

    // Pad or trim signature to match modulus length if needed
    std::vector<uint8_t> sig_norm(modulus_be.size(), 0);
    if (signature_be.size() <= modulus_be.size()) {
        std::memcpy(sig_norm.data() + (modulus_be.size() - signature_be.size()),
                    signature_be.data(), signature_be.size());
    } else {
        BCryptDestroyKey(kh);
        return false;
    }

    BCRYPT_PKCS1_PADDING_INFO pad{};
    NTSTATUS st = static_cast<NTSTATUS>(0xC0000001L);
    if (use_sha512) {
        auto digest = sha512(message);
        pad.pszAlgId = BCRYPT_SHA512_ALGORITHM;
        st = BCryptVerifySignature(
            kh, &pad, digest.data(), static_cast<ULONG>(digest.size()),
            sig_norm.data(), static_cast<ULONG>(sig_norm.size()), BCRYPT_PAD_PKCS1);
    } else {
        auto digest = sha256(message);
        pad.pszAlgId = BCRYPT_SHA256_ALGORITHM;
        st = BCryptVerifySignature(
            kh, &pad, digest.data(), static_cast<ULONG>(digest.size()),
            sig_norm.data(), static_cast<ULONG>(sig_norm.size()), BCRYPT_PAD_PKCS1);
    }
    BCryptDestroyKey(kh);
    return BCRYPT_SUCCESS(st);
}

std::optional<std::vector<uint8_t>> rsa_sign_pkcs1(
    std::span<const uint8_t> modulus_be,
    std::span<const uint8_t> exponent_be,
    std::span<const uint8_t> prime1_be,
    std::span<const uint8_t> prime2_be,
    std::span<const uint8_t> message,
    bool use_sha512) noexcept {
    while (!modulus_be.empty() && modulus_be.front() == 0) modulus_be = modulus_be.subspan(1);
    while (!exponent_be.empty() && exponent_be.front() == 0) exponent_be = exponent_be.subspan(1);
    while (!prime1_be.empty() && prime1_be.front() == 0) prime1_be = prime1_be.subspan(1);
    while (!prime2_be.empty() && prime2_be.front() == 0) prime2_be = prime2_be.subspan(1);
    if (modulus_be.empty() || exponent_be.empty() || prime1_be.empty() || prime2_be.empty()) {
        return std::nullopt;
    }

    BCRYPT_ALG_HANDLE alg = alg_rsa();
    if (!alg) return std::nullopt;

    const size_t blob_size = sizeof(BCRYPT_RSAKEY_BLOB) +
                             exponent_be.size() + modulus_be.size() +
                             prime1_be.size() + prime2_be.size();
    std::vector<uint8_t> blob(blob_size, 0);
    auto* hdr = reinterpret_cast<BCRYPT_RSAKEY_BLOB*>(blob.data());
    hdr->Magic = BCRYPT_RSAPRIVATE_MAGIC;
    hdr->BitLength = static_cast<ULONG>(modulus_be.size() * 8);
    hdr->cbPublicExp = static_cast<ULONG>(exponent_be.size());
    hdr->cbModulus = static_cast<ULONG>(modulus_be.size());
    hdr->cbPrime1 = static_cast<ULONG>(prime1_be.size());
    hdr->cbPrime2 = static_cast<ULONG>(prime2_be.size());

    size_t off = sizeof(BCRYPT_RSAKEY_BLOB);
    std::memcpy(blob.data() + off, exponent_be.data(), exponent_be.size()); off += exponent_be.size();
    std::memcpy(blob.data() + off, modulus_be.data(), modulus_be.size());   off += modulus_be.size();
    std::memcpy(blob.data() + off, prime1_be.data(), prime1_be.size());     off += prime1_be.size();
    std::memcpy(blob.data() + off, prime2_be.data(), prime2_be.size());

    BCRYPT_KEY_HANDLE kh = nullptr;
    const NTSTATUS imp_st = BCryptImportKeyPair(
        alg, nullptr, BCRYPT_RSAPRIVATE_BLOB, &kh, blob.data(), static_cast<ULONG>(blob.size()), 0);
    secure_wipe(blob.data(), blob.size());
    if (!BCRYPT_SUCCESS(imp_st) || !kh) {
        return std::nullopt;
    }

    BCRYPT_PKCS1_PADDING_INFO pad{};
    std::vector<uint8_t> digest;
    if (use_sha512) {
        auto d = sha512(message);
        digest.assign(d.begin(), d.end());
        pad.pszAlgId = BCRYPT_SHA512_ALGORITHM;
    } else {
        auto d = sha256(message);
        digest.assign(d.begin(), d.end());
        pad.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    }

    ULONG sig_len = 0;
    NTSTATUS st = BCryptSignHash(
        kh, &pad, digest.data(), static_cast<ULONG>(digest.size()),
        nullptr, 0, &sig_len, BCRYPT_PAD_PKCS1);
    if (!BCRYPT_SUCCESS(st) || sig_len == 0) {
        BCryptDestroyKey(kh);
        return std::nullopt;
    }

    std::vector<uint8_t> sig(sig_len);
    ULONG actual = 0;
    st = BCryptSignHash(
        kh, &pad, digest.data(), static_cast<ULONG>(digest.size()),
        sig.data(), sig_len, &actual, BCRYPT_PAD_PKCS1);
    BCryptDestroyKey(kh);
    if (!BCRYPT_SUCCESS(st)) {
        return std::nullopt;
    }
    sig.resize(actual);
    return sig;
}

bool ecdsa_p256_verify(
    std::span<const uint8_t, 32> qx_be,
    std::span<const uint8_t, 32> qy_be,
    std::span<const uint8_t> message,
    std::span<const uint8_t, 32> r_be,
    std::span<const uint8_t, 32> s_be) noexcept {
    BCRYPT_ALG_HANDLE alg = alg_ecdsa_p256();
    if (!alg) return false;

    std::array<uint8_t, sizeof(BCRYPT_ECCKEY_BLOB) + 64> blob{};
    auto* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
    hdr->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    hdr->cbKey = 32;
    std::memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), qx_be.data(), 32);
    std::memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB) + 32, qy_be.data(), 32);

    BCRYPT_KEY_HANDLE kh = nullptr;
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(
            alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &kh, blob.data(), static_cast<ULONG>(blob.size()), 0))) {
        return false;
    }

    auto digest = sha256(message);
    std::array<uint8_t, 64> sig{};
    std::memcpy(sig.data(), r_be.data(), 32);
    std::memcpy(sig.data() + 32, s_be.data(), 32);

    const NTSTATUS st = BCryptVerifySignature(
        kh, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
        sig.data(), static_cast<ULONG>(sig.size()), 0);
    BCryptDestroyKey(kh);
    return BCRYPT_SUCCESS(st);
}

std::optional<std::array<uint8_t, 64>> ecdsa_p256_sign(
    std::span<const uint8_t, 32> qx_be,
    std::span<const uint8_t, 32> qy_be,
    std::span<const uint8_t, 32> d_be,
    std::span<const uint8_t> message) noexcept {
    BCRYPT_ALG_HANDLE alg = alg_ecdsa_p256();
    if (!alg) return std::nullopt;

    std::array<uint8_t, sizeof(BCRYPT_ECCKEY_BLOB) + 96> blob{};
    auto* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
    hdr->dwMagic = BCRYPT_ECDSA_PRIVATE_P256_MAGIC;
    hdr->cbKey = 32;
    std::memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), qx_be.data(), 32);
    std::memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB) + 32, qy_be.data(), 32);
    std::memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB) + 64, d_be.data(), 32);

    BCRYPT_KEY_HANDLE kh = nullptr;
    const NTSTATUS imp_st = BCryptImportKeyPair(
        alg, nullptr, BCRYPT_ECCPRIVATE_BLOB, &kh, blob.data(), static_cast<ULONG>(blob.size()), 0);
    secure_wipe(blob.data(), blob.size());
    if (!BCRYPT_SUCCESS(imp_st) || !kh) {
        return std::nullopt;
    }

    auto digest = sha256(message);
    std::array<uint8_t, 64> sig{};
    ULONG actual = 0;
    const NTSTATUS st = BCryptSignHash(
        kh, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
        sig.data(), static_cast<ULONG>(sig.size()), &actual, 0);
    BCryptDestroyKey(kh);
    if (!BCRYPT_SUCCESS(st) || actual != 64) {
        return std::nullopt;
    }
    return sig;
}

std::string base64_encode(std::span<const uint8_t> data, bool pad) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);

    size_t i = 0;
    while (i + 3 <= data.size()) {
        const uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                           (static_cast<uint32_t>(data[i + 1]) << 8) |
                           static_cast<uint32_t>(data[i + 2]);
        out.push_back(kAlphabet[(v >> 18) & 0x3F]);
        out.push_back(kAlphabet[(v >> 12) & 0x3F]);
        out.push_back(kAlphabet[(v >> 6) & 0x3F]);
        out.push_back(kAlphabet[v & 0x3F]);
        i += 3;
    }
    const size_t rem = data.size() - i;
    if (rem == 1) {
        const uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(kAlphabet[(v >> 18) & 0x3F]);
        out.push_back(kAlphabet[(v >> 12) & 0x3F]);
        if (pad) {
            out.push_back('=');
            out.push_back('=');
        }
    } else if (rem == 2) {
        const uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                           (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(kAlphabet[(v >> 18) & 0x3F]);
        out.push_back(kAlphabet[(v >> 12) & 0x3F]);
        out.push_back(kAlphabet[(v >> 6) & 0x3F]);
        if (pad) {
            out.push_back('=');
        }
    }
    return out;
}

std::optional<std::vector<uint8_t>> base64_decode(std::string_view text) {
    auto decode_char = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };

    std::vector<uint8_t> out;
    out.reserve((text.size() * 3) / 4);
    uint32_t buf = 0;
    int bits = 0;
    bool seen_pad = false;

    for (unsigned char c : text) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') {
            seen_pad = true;
            continue;
        }
        if (seen_pad) return std::nullopt;
        const int v = decode_char(c);
        if (v < 0) return std::nullopt;
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return out;
}

} // namespace zt::crypto
