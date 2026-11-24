#include "crypto/curve25519.hpp"
#include "crypto/cng.hpp"

#include <cstring>

namespace zt::crypto {

namespace {

// 16-limb signed 16-bit field element modulo p = 2^255 - 19 (TweetNaCl constant-time arithmetic).
using gf = int64_t[16];

constexpr gf kGf0 = {0};
constexpr gf kGf1 = {1};
constexpr gf k121665 = {0xDB41, 1};
constexpr gf kD = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
constexpr gf kD2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
constexpr gf kX = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
constexpr gf kY = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
constexpr gf kI = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

// Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian bytes)
constexpr uint64_t kL[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

inline void set25519(gf r, const gf a) noexcept {
    for (int i = 0; i < 16; ++i) r[i] = a[i];
}

inline void car25519(gf o) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        const int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

inline void sel25519(gf p, gf q, int b) noexcept {
    const int64_t c = ~(static_cast<int64_t>(b) - 1);
    for (int i = 0; i < 16; ++i) {
        const int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

inline void pack25519(uint8_t* o, const gf n) noexcept {
    gf m, t;
    for (int i = 0; i < 16; ++i) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        const int b = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
        o[2 * i + 1] = static_cast<uint8_t>((t[i] >> 8) & 0xff);
    }
}

inline int neq25519(const gf a, const gf b) noexcept {
    uint8_t c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    return constant_time_equal(c, d) ? 0 : 1;
}

inline uint8_t par25519(const gf a) noexcept {
    uint8_t d[32];
    pack25519(d, a);
    return static_cast<uint8_t>(d[0] & 1);
}

inline void unpack25519(gf o, const uint8_t* n) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
}

inline void fe_add(gf o, const gf a, const gf b) noexcept {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

inline void fe_sub(gf o, const gf a, const gf b) noexcept {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

inline void fe_mul(gf o, const gf a, const gf b) noexcept {
    int64_t t[31]{};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    car25519(o);
    car25519(o);
}

inline void fe_sq(gf o, const gf a) noexcept {
    fe_mul(o, a, a);
}

void fe_inv(gf o, const gf i) noexcept {
    gf c;
    set25519(c, i);
    for (int a = 253; a >= 0; --a) {
        fe_sq(c, c);
        if (a != 2 && a != 4) fe_mul(c, c, i);
    }
    set25519(o, c);
}

void pow2523(gf o, const gf i) noexcept {
    gf c;
    set25519(c, i);
    for (int a = 250; a >= 0; --a) {
        fe_sq(c, c);
        if (a != 1) fe_mul(c, c, i);
    }
    set25519(o, c);
}

// Extended twisted Edwards point P = (X, Y, Z, T)
void ed_add(gf p[4], gf q[4]) noexcept {
    gf a, b, c, d, t, e, f, g, h;
    fe_sub(a, p[1], p[0]);
    fe_sub(t, q[1], q[0]);
    fe_mul(a, a, t);
    fe_add(b, p[0], p[1]);
    fe_add(t, q[0], q[1]);
    fe_mul(b, b, t);
    fe_mul(c, p[3], q[3]);
    fe_mul(c, c, kD2);
    fe_mul(d, p[2], q[2]);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);

    fe_mul(p[0], e, f);
    fe_mul(p[1], h, g);
    fe_mul(p[2], g, f);
    fe_mul(p[3], e, h);
}

void ed_cswap(gf p[4], gf q[4], uint8_t b) noexcept {
    for (int i = 0; i < 4; ++i) {
        sel25519(p[i], q[i], b);
    }
}

void ed_pack(uint8_t r[32], gf p[4]) noexcept {
    gf tx, ty, zi;
    fe_inv(zi, p[2]);
    fe_mul(tx, p[0], zi);
    fe_mul(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= static_cast<uint8_t>(par25519(tx) << 7);
}

void ed_scalarmult(gf p[4], gf q[4], const uint8_t s[32]) noexcept {
    set25519(p[0], kGf0);
    set25519(p[1], kGf1);
    set25519(p[2], kGf1);
    set25519(p[3], kGf0);
    for (int i = 255; i >= 0; --i) {
        const uint8_t b = static_cast<uint8_t>((s[i / 8] >> (i & 7)) & 1);
        ed_cswap(p, q, b);
        ed_add(q, p);
        ed_add(p, p);
        ed_cswap(p, q, b);
    }
}

void ed_scalarbase(gf p[4], const uint8_t s[32]) noexcept {
    gf q[4];
    set25519(q[0], kX);
    set25519(q[1], kY);
    set25519(q[2], kGf1);
    fe_mul(q[3], kX, kY);
    ed_scalarmult(p, q, s);
}

int ed_unpackneg(gf r[4], const uint8_t p[32]) noexcept {
    gf t, chk, num, den, den2, den4, den6;
    set25519(r[2], kGf1);
    unpack25519(r[1], p);
    fe_sq(num, r[1]);
    fe_mul(den, num, kD);
    fe_sub(num, num, r[2]);
    fe_add(den, r[2], den);

    fe_sq(den2, den);
    fe_sq(den4, den2);
    fe_mul(den6, den4, den2);
    fe_mul(t, den6, num);
    fe_mul(t, t, den);

    pow2523(t, t);
    fe_mul(t, t, num);
    fe_mul(t, t, den);
    fe_mul(t, t, den);
    fe_mul(r[0], t, den);

    fe_sq(chk, r[0]);
    fe_mul(chk, chk, den);
    if (neq25519(chk, num)) fe_mul(r[0], r[0], kI);

    fe_sq(chk, r[0]);
    fe_mul(chk, chk, den);
    if (neq25519(chk, num)) return -1;

    if (par25519(r[0]) == (p[31] >> 7)) fe_sub(r[0], kGf0, r[0]);

    fe_mul(r[3], r[0], r[1]);
    return 0;
}

void modL(uint8_t r[32], int64_t x[64]) noexcept {
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        int j = i - 32;
        for (; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * static_cast<int64_t>(kL[j - (i - 32)]);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[j] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * static_cast<int64_t>(kL[j]);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * static_cast<int64_t>(kL[j]);
    }
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = static_cast<uint8_t>(x[i] & 255);
    }
}

void reduce64(uint8_t r[64]) noexcept {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = static_cast<int64_t>(r[i]);
    for (int i = 0; i < 64; ++i) r[i] = 0;
    modL(r, x);
}

// Strict canonical check: ensure s < L (RFC 8032 malleability defense).
bool is_canonical_scalar(std::span<const uint8_t, 32> s) noexcept {
    for (int i = 31; i >= 0; --i) {
        if (s[static_cast<size_t>(i)] < static_cast<uint8_t>(kL[i])) return true;
        if (s[static_cast<size_t>(i)] > static_cast<uint8_t>(kL[i])) return false;
    }
    return false; // equal to L is non-canonical
}

} // namespace

bool x25519_scalarmult(
    std::span<uint8_t, 32> shared_out,
    std::span<const uint8_t, 32> scalar,
    std::span<const uint8_t, 32> peer_public) noexcept {
    uint8_t z[32];
    std::memcpy(z, scalar.data(), 32);
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    gf x, a, b, c, d, e, f;
    unpack25519(x, peer_public.data());
    for (int i = 0; i < 16; ++i) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;

    for (int i = 254; i >= 0; --i) {
        const int r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_add(c, b, d);
        fe_sub(b, b, d);
        fe_sq(d, e);
        fe_sq(f, a);
        fe_mul(a, c, a);
        fe_mul(c, b, e);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_sq(b, a);
        fe_sub(c, d, f);
        fe_mul(a, c, k121665);
        fe_add(a, a, d);
        fe_mul(c, c, a);
        fe_mul(a, d, f);
        fe_mul(d, b, x);
        fe_sq(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }

    fe_inv(c, c);
    fe_mul(a, a, c);
    pack25519(shared_out.data(), a);
    secure_wipe(z, sizeof(z));

    // RFC 7748 Section 6.1: reject all-zero shared secret (low-order peer public key)
    volatile uint8_t nonzero = 0;
    for (uint8_t byte : shared_out) {
        nonzero = static_cast<uint8_t>(nonzero | byte);
    }
    return nonzero != 0;
}

void x25519_public_key(
    std::span<uint8_t, 32> pub_out,
    std::span<const uint8_t, 32> priv_scalar) noexcept {
    static constexpr std::array<uint8_t, 32> kBasepoint{9};
    (void)x25519_scalarmult(pub_out, priv_scalar, kBasepoint);
}

void ed25519_public_key(
    std::span<uint8_t, 32> pub_out,
    std::span<const uint8_t, 32> seed) {
    auto d = sha512(seed);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;

    gf p[4];
    ed_scalarbase(p, d.data());
    ed_pack(pub_out.data(), p);
    secure_wipe(d.data(), d.size());
}

void ed25519_sign(
    std::span<uint8_t, 64> sig_out,
    std::span<const uint8_t> message,
    std::span<const uint8_t, 32> seed,
    std::span<const uint8_t, 32> pub_key) {
    auto az = sha512(seed);
    az[0] &= 248;
    az[31] &= 127;
    az[31] |= 64;

    // r = SHA-512(az[32..63] || message) mod L
    Sha512 h_r;
    h_r.update(std::span<const uint8_t>(az.data() + 32, 32));
    h_r.update(message);
    auto r_hash = h_r.finalize();
    reduce64(r_hash.data());

    gf p[4];
    ed_scalarbase(p, r_hash.data());
    ed_pack(sig_out.data(), p);

    // h = SHA-512(R || A || message) mod L
    Sha512 h_k;
    h_k.update(std::span<const uint8_t>(sig_out.data(), 32));
    h_k.update(pub_key);
    h_k.update(message);
    auto hram = h_k.finalize();
    reduce64(hram.data());

    // S = (r + h * a) mod L
    int64_t x[64]{};
    for (int i = 0; i < 32; ++i) x[i] = static_cast<int64_t>(r_hash[static_cast<size_t>(i)]);
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 32; ++j) {
            x[i + j] += static_cast<int64_t>(hram[static_cast<size_t>(i)]) *
                        static_cast<int64_t>(az[static_cast<size_t>(j)]);
        }
    }
    modL(sig_out.data() + 32, x);

    secure_wipe(az.data(), az.size());
    secure_wipe(r_hash.data(), r_hash.size());
    secure_wipe(x, sizeof(x));
}

bool ed25519_verify(
    std::span<const uint8_t, 64> sig,
    std::span<const uint8_t> message,
    std::span<const uint8_t, 32> pub_key) {
    // Reject non-canonical S >= L (RFC 8032 Section 5.1.7)
    if (!is_canonical_scalar(sig.subspan<32, 32>())) {
        return false;
    }

    gf p[4], q[4];
    if (ed_unpackneg(q, pub_key.data()) != 0) {
        return false;
    }

    Sha512 h_k;
    h_k.update(sig.subspan<0, 32>());
    h_k.update(pub_key);
    h_k.update(message);
    auto h = h_k.finalize();
    reduce64(h.data());

    ed_scalarmult(p, q, h.data());
    ed_scalarbase(q, sig.data() + 32);
    ed_add(p, q);

    uint8_t check[32];
    ed_pack(check, p);
    return constant_time_equal(check, sig.subspan<0, 32>());
}

} // namespace zt::crypto
