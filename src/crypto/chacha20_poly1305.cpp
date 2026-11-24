#include "crypto/chacha20_poly1305.hpp"
#include "crypto/cng.hpp"

#include <algorithm>
#include <cstring>
#include <vector>

namespace zt::crypto {

namespace {

inline uint32_t load_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

inline uint32_t rotl32(uint32_t v, int n) noexcept {
    return (v << n) | (v >> (32 - n));
}

inline void quarter_round(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) noexcept {
    a += b; d ^= a; d = rotl32(d, 16);
    c += d; b ^= c; b = rotl32(b, 12);
    a += b; d ^= a; d = rotl32(d, 8);
    c += d; b ^= c; b = rotl32(b, 7);
}

void chacha20_block(
    const uint32_t initial[16],
    uint8_t out[64]) noexcept {
    uint32_t x[16];
    std::memcpy(x, initial, sizeof(x));

    for (int i = 0; i < 10; ++i) {
        // Column rounds
        quarter_round(x[0], x[4], x[8], x[12]);
        quarter_round(x[1], x[5], x[9], x[13]);
        quarter_round(x[2], x[6], x[10], x[14]);
        quarter_round(x[3], x[7], x[11], x[15]);
        // Diagonal rounds
        quarter_round(x[0], x[5], x[10], x[15]);
        quarter_round(x[1], x[6], x[11], x[12]);
        quarter_round(x[2], x[7], x[8], x[13]);
        quarter_round(x[3], x[4], x[9], x[14]);
    }

    for (int i = 0; i < 16; ++i) {
        store_le32(out + 4 * i, x[i] + initial[i]);
    }
    secure_wipe(x, sizeof(x));
}

// Poly1305 streaming state (5x26-bit limbs, Donna algorithm — zero __int128 required)
struct Poly1305State {
    uint32_t r[5]{};
    uint32_t h[5]{};
    uint32_t pad[4]{};
    uint8_t buf[16]{};
    size_t leftover = 0;

    void init(std::span<const uint8_t, 32> key) noexcept {
        // r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
        const uint32_t t0 = load_le32(key.data() + 0);
        const uint32_t t1 = load_le32(key.data() + 4);
        const uint32_t t2 = load_le32(key.data() + 8);
        const uint32_t t3 = load_le32(key.data() + 12);

        r[0] = (t0) & 0x03ffffffu;
        r[1] = ((t0 >> 26) | (t1 << 6)) & 0x03ffff03u;
        r[2] = ((t1 >> 20) | (t2 << 12)) & 0x03ffc0ffu;
        r[3] = ((t2 >> 14) | (t3 << 18)) & 0x03f03fffu;
        r[4] = (t3 >> 8) & 0x000fffffu;

        pad[0] = load_le32(key.data() + 16);
        pad[1] = load_le32(key.data() + 20);
        pad[2] = load_le32(key.data() + 24);
        pad[3] = load_le32(key.data() + 28);
    }

    void block(const uint8_t m[16], bool is_final) noexcept {
        const uint32_t hibit = is_final ? 0u : (1u << 24);
        const uint32_t r0 = r[0], r1 = r[1], r2 = r[2], r3 = r[3], r4 = r[4];
        const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;

        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];

        const uint32_t t0 = load_le32(m + 0);
        const uint32_t t1 = load_le32(m + 4);
        const uint32_t t2 = load_le32(m + 8);
        const uint32_t t3 = load_le32(m + 12);

        h0 += t0 & 0x03ffffffu;
        h1 += ((t0 >> 26) | (t1 << 6)) & 0x03ffffffu;
        h2 += ((t1 >> 20) | (t2 << 12)) & 0x03ffffffu;
        h3 += ((t2 >> 14) | (t3 << 18)) & 0x03ffffffu;
        h4 += (t3 >> 8) | hibit;

        const uint64_t d0 = static_cast<uint64_t>(h0) * r0 + static_cast<uint64_t>(h1) * s4 +
                            static_cast<uint64_t>(h2) * s3 + static_cast<uint64_t>(h3) * s2 +
                            static_cast<uint64_t>(h4) * s1;
        uint64_t d1 = static_cast<uint64_t>(h0) * r1 + static_cast<uint64_t>(h1) * r0 +
                      static_cast<uint64_t>(h2) * s4 + static_cast<uint64_t>(h3) * s3 +
                      static_cast<uint64_t>(h4) * s2;
        uint64_t d2 = static_cast<uint64_t>(h0) * r2 + static_cast<uint64_t>(h1) * r1 +
                      static_cast<uint64_t>(h2) * r0 + static_cast<uint64_t>(h3) * s4 +
                      static_cast<uint64_t>(h4) * s3;
        uint64_t d3 = static_cast<uint64_t>(h0) * r3 + static_cast<uint64_t>(h1) * r2 +
                      static_cast<uint64_t>(h2) * r1 + static_cast<uint64_t>(h3) * r0 +
                      static_cast<uint64_t>(h4) * s4;
        uint64_t d4 = static_cast<uint64_t>(h0) * r4 + static_cast<uint64_t>(h1) * r3 +
                      static_cast<uint64_t>(h2) * r2 + static_cast<uint64_t>(h3) * r1 +
                      static_cast<uint64_t>(h4) * r0;

        uint32_t c;
        c = static_cast<uint32_t>(d0 >> 26); h0 = static_cast<uint32_t>(d0) & 0x03ffffffu;
        d1 += c; c = static_cast<uint32_t>(d1 >> 26); h1 = static_cast<uint32_t>(d1) & 0x03ffffffu;
        d2 += c; c = static_cast<uint32_t>(d2 >> 26); h2 = static_cast<uint32_t>(d2) & 0x03ffffffu;
        d3 += c; c = static_cast<uint32_t>(d3 >> 26); h3 = static_cast<uint32_t>(d3) & 0x03ffffffu;
        d4 += c; c = static_cast<uint32_t>(d4 >> 26); h4 = static_cast<uint32_t>(d4) & 0x03ffffffu;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x03ffffffu;
        h1 += c;

        h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4;
    }

    void update(std::span<const uint8_t> data) noexcept {
        size_t pos = 0;
        if (leftover > 0) {
            const size_t want = std::min(16 - leftover, data.size());
            std::memcpy(buf + leftover, data.data(), want);
            leftover += want;
            pos += want;
            if (leftover < 16) return;
            block(buf, false);
            leftover = 0;
        }
        while (pos + 16 <= data.size()) {
            block(data.data() + pos, false);
            pos += 16;
        }
        if (pos < data.size()) {
            leftover = data.size() - pos;
            std::memcpy(buf, data.data() + pos, leftover);
        }
    }

    std::array<uint8_t, 16> finish() noexcept {
        if (leftover > 0) {
            buf[leftover] = 1;
            for (size_t i = leftover + 1; i < 16; ++i) buf[i] = 0;
            block(buf, true);
        }

        // Full carry
        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
        uint32_t c;
        c = h1 >> 26; h1 &= 0x03ffffffu;
        h2 += c; c = h2 >> 26; h2 &= 0x03ffffffu;
        h3 += c; c = h3 >> 26; h3 &= 0x03ffffffu;
        h4 += c; c = h4 >> 26; h4 &= 0x03ffffffu;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x03ffffffu;
        h1 += c;

        // Compute h + -p = h + 5 - 2^130
        uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x03ffffffu;
        uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x03ffffffu;
        uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x03ffffffu;
        uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x03ffffffu;
        uint32_t g4 = h4 + c - (1u << 26);

        // Select h if h < p, or g if h >= p
        uint32_t mask = (g4 >> 31) - 1u;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        // Repack into 32-bit words + add pad
        h0 = (h0 | (h1 << 26)) & 0xffffffffu;
        h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
        h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
        h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

        uint64_t f;
        f = static_cast<uint64_t>(h0) + pad[0];                h0 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h1) + pad[1] + (f >> 32);    h1 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h2) + pad[2] + (f >> 32);    h2 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h3) + pad[3] + (f >> 32);    h3 = static_cast<uint32_t>(f);

        std::array<uint8_t, 16> mac{};
        store_le32(mac.data() + 0, h0);
        store_le32(mac.data() + 4, h1);
        store_le32(mac.data() + 8, h2);
        store_le32(mac.data() + 12, h3);

        secure_wipe(this, sizeof(*this));
        return mac;
    }
};

} // namespace

void chacha20_xor(
    std::span<const uint8_t, 32> key,
    uint32_t counter,
    std::span<const uint8_t, 12> nonce,
    std::span<const uint8_t> in,
    std::span<uint8_t> out) noexcept {
    if (in.size() != out.size()) return;
    uint32_t state[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        load_le32(key.data() + 0),  load_le32(key.data() + 4),
        load_le32(key.data() + 8),  load_le32(key.data() + 12),
        load_le32(key.data() + 16), load_le32(key.data() + 20),
        load_le32(key.data() + 24), load_le32(key.data() + 28),
        counter,
        load_le32(nonce.data() + 0),
        load_le32(nonce.data() + 4),
        load_le32(nonce.data() + 8),
    };

    uint8_t block[64];
    size_t pos = 0;
    while (pos < in.size()) {
        chacha20_block(state, block);
        ++state[12];
        const size_t n = std::min<size_t>(64, in.size() - pos);
        for (size_t i = 0; i < n; ++i) {
            out[pos + i] = static_cast<uint8_t>(in[pos + i] ^ block[i]);
        }
        pos += n;
    }
    secure_wipe(block, sizeof(block));
    secure_wipe(state, sizeof(state));
}

std::array<uint8_t, 16> poly1305_mac(
    std::span<const uint8_t, 32> otk,
    std::span<const uint8_t> msg) noexcept {
    Poly1305State st;
    st.init(otk);
    st.update(msg);
    return st.finish();
}

OpenSshChaCha20Poly1305::~OpenSshChaCha20Poly1305() {
    reset();
}

void OpenSshChaCha20Poly1305::init(std::span<const uint8_t, 64> key) noexcept {
    std::memcpy(k1_.data(), key.data(), 32);
    std::memcpy(k2_.data(), key.data() + 32, 32);
    initialized_ = true;
}

void OpenSshChaCha20Poly1305::reset() noexcept {
    secure_wipe(k1_.data(), k1_.size());
    secure_wipe(k2_.data(), k2_.size());
    initialized_ = false;
}

std::array<uint8_t, 12> OpenSshChaCha20Poly1305::make_nonce(uint32_t seqnr) noexcept {
    // OpenSSH uses DJB ChaCha20 with 64-bit counter (hi=0) + 64-bit big-endian seqnr.
    // Equivalent in IETF 96-bit nonce layout: [0,0,0,0, 0,0,0,0, seq_be32].
    return {
        0, 0, 0, 0,
        0, 0, 0, 0,
        static_cast<uint8_t>((seqnr >> 24) & 0xFF),
        static_cast<uint8_t>((seqnr >> 16) & 0xFF),
        static_cast<uint8_t>((seqnr >> 8) & 0xFF),
        static_cast<uint8_t>(seqnr & 0xFF),
    };
}

void OpenSshChaCha20Poly1305::crypt_length(
    uint32_t seqnr,
    std::span<const uint8_t, 4> in,
    std::span<uint8_t, 4> out) const noexcept {
    const auto nonce = make_nonce(seqnr);
    chacha20_xor(k2_, 0, nonce, in, out);
}

void OpenSshChaCha20Poly1305::encrypt_packet(
    uint32_t seqnr,
    std::span<const uint8_t, 4> plain_len_be,
    std::span<const uint8_t> plain_payload,
    std::span<uint8_t, 4> enc_len_out,
    std::span<uint8_t> enc_payload_out,
    std::span<uint8_t, 16> tag_out) const noexcept {
    const auto nonce = make_nonce(seqnr);

    // 1. Encrypt 4-byte packet length using K2, counter 0
    chacha20_xor(k2_, 0, nonce, plain_len_be, enc_len_out);

    // 2. Generate Poly1305 OTK using K1, counter 0
    std::array<uint8_t, 32> zeros{};
    std::array<uint8_t, 32> otk{};
    chacha20_xor(k1_, 0, nonce, zeros, otk);

    // 3. Encrypt payload using K1, counter 1
    chacha20_xor(k1_, 1, nonce, plain_payload, enc_payload_out);

    // 4. Poly1305 MAC over enc_len || enc_payload
    Poly1305State st;
    st.init(otk);
    st.update(enc_len_out);
    st.update(enc_payload_out);
    const auto mac = st.finish();
    std::memcpy(tag_out.data(), mac.data(), 16);
    secure_wipe(otk.data(), otk.size());
}

bool OpenSshChaCha20Poly1305::decrypt_packet(
    uint32_t seqnr,
    std::span<const uint8_t, 4> enc_len,
    std::span<const uint8_t> enc_payload,
    std::span<const uint8_t, 16> tag,
    std::span<uint8_t> plain_payload_out) const noexcept {
    if (!initialized_ || enc_payload.size() != plain_payload_out.size()) return false;
    const auto nonce = make_nonce(seqnr);

    std::array<uint8_t, 32> zeros{};
    std::array<uint8_t, 32> otk{};
    chacha20_xor(k1_, 0, nonce, zeros, otk);

    Poly1305State st;
    st.init(otk);
    st.update(enc_len);
    st.update(enc_payload);
    const auto expected = st.finish();
    secure_wipe(otk.data(), otk.size());

    if (!constant_time_equal(expected, tag)) {
        return false;
    }

    chacha20_xor(k1_, 1, nonce, enc_payload, plain_payload_out);
    return true;
}

} // namespace zt::crypto
