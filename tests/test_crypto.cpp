#include "test_harness.hpp"

#include "crypto/chacha20_poly1305.hpp"
#include "crypto/cng.hpp"
#include "crypto/curve25519.hpp"
#include "crypto/openssh_key.hpp"
#include "ssh/ssh_wire.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> from_hex(std::string_view hex) {
    std::vector<uint8_t> out;
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        return 0;
    };
    for (size_t i = 0; i + 1 < hex.size();) {
        if (hex[i] == ' ' || hex[i] == '\n') { ++i; continue; }
        out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
        i += 2;
    }
    return out;
}

template <size_t N>
std::array<uint8_t, N> arr_hex(std::string_view hex) {
    auto v = from_hex(hex);
    ZT_ASSERT_EQ(v.size(), N);
    std::array<uint8_t, N> a{};
    std::memcpy(a.data(), v.data(), N);
    return a;
}

} // namespace

// RFC 7748 Section 6.1 X25519 Test Vector
ZT_TEST(crypto_x25519_rfc7748) {
    const auto alice_priv = arr_hex<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const auto alice_pub_exp = arr_hex<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    const auto bob_priv = arr_hex<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    const auto bob_pub_exp = arr_hex<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    const auto shared_exp = arr_hex<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    std::array<uint8_t, 32> alice_pub{}, bob_pub{}, shared_a{}, shared_b{};
    zt::crypto::x25519_public_key(alice_pub, alice_priv);
    zt::crypto::x25519_public_key(bob_pub, bob_priv);
    ZT_ASSERT(alice_pub == alice_pub_exp);
    ZT_ASSERT(bob_pub == bob_pub_exp);

    ZT_ASSERT(zt::crypto::x25519_scalarmult(shared_a, alice_priv, bob_pub));
    ZT_ASSERT(zt::crypto::x25519_scalarmult(shared_b, bob_priv, alice_pub));
    ZT_ASSERT(shared_a == shared_exp);
    ZT_ASSERT(shared_b == shared_exp);

    // Reject all-zero low-order peer key
    std::array<uint8_t, 32> zero_pub{};
    std::array<uint8_t, 32> bad_shared{};
    ZT_ASSERT(!zt::crypto::x25519_scalarmult(bad_shared, alice_priv, zero_pub));
}

// RFC 8032 Section 7.1 Ed25519 Test Vectors 1 & 2
ZT_TEST(crypto_ed25519_rfc8032) {
    // Test 1: empty message
    {
        const auto seed = arr_hex<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        const auto pub_exp = arr_hex<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        const auto sig_exp = arr_hex<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

        std::array<uint8_t, 32> pub{};
        std::array<uint8_t, 64> sig{};
        zt::crypto::ed25519_public_key(pub, seed);
        ZT_ASSERT(pub == pub_exp);

        zt::crypto::ed25519_sign(sig, {}, seed, pub);
        ZT_ASSERT(sig == sig_exp);
        ZT_ASSERT(zt::crypto::ed25519_verify(sig, {}, pub));

        // Tampered signature must fail
        sig[0] ^= 0x01;
        ZT_ASSERT(!zt::crypto::ed25519_verify(sig, {}, pub));
    }

    // Test 2: 1-byte message 0x72
    {
        const auto seed = arr_hex<32>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        const auto pub_exp = arr_hex<32>("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        const auto sig_exp = arr_hex<64>(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        const uint8_t msg[1] = {0x72};

        std::array<uint8_t, 32> pub{};
        std::array<uint8_t, 64> sig{};
        zt::crypto::ed25519_public_key(pub, seed);
        ZT_ASSERT(pub == pub_exp);
        zt::crypto::ed25519_sign(sig, msg, seed, pub);
        ZT_ASSERT(sig == sig_exp);
        ZT_ASSERT(zt::crypto::ed25519_verify(sig, msg, pub));
    }
}

// RFC 8439 ChaCha20 (Section 2.4.2) & Poly1305 (Section 2.5.2) + OpenSSH packet cipher
ZT_TEST(crypto_chacha20_poly1305_rfc8439) {
    // ChaCha20 RFC 8439 2.4.2
    {
        const auto key = arr_hex<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        const auto nonce = arr_hex<12>("000000000000004a00000000");
        const std::string_view pt =
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        const auto ct_exp = from_hex(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
            "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
            "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
            "5af90bbf74a35be6b40b8eedf2785e42874d");

        std::vector<uint8_t> ct(pt.size());
        zt::crypto::chacha20_xor(
            key, 1, nonce,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pt.data()), pt.size()),
            ct);
        ZT_ASSERT(ct == ct_exp);
    }

    // Poly1305 RFC 8439 2.5.2
    {
        const auto otk = arr_hex<32>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        const std::string_view msg = "Cryptographic Forum Research Group";
        const auto tag_exp = arr_hex<16>("a8061dc1305136c6c22b8baf0c0127a9");
        const auto tag = zt::crypto::poly1305_mac(
            otk, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()));
        ZT_ASSERT(tag == tag_exp);
    }

    // OpenSSH chacha20-poly1305@openssh.com roundtrip + tamper detection
    {
        std::array<uint8_t, 64> key{};
        ZT_ASSERT(zt::crypto::random_bytes(key));
        zt::crypto::OpenSshChaCha20Poly1305 cipher;
        cipher.init(key);

        const std::array<uint8_t, 4> plain_len{0, 0, 0, 16};
        const std::array<uint8_t, 16> plain_body{4, 'H', 'e', 'l', 'l', 'o', ' ', 'S', 'S', 'H', '!', '!', 0, 0, 0, 0};
        std::array<uint8_t, 4> enc_len{};
        std::array<uint8_t, 16> enc_body{};
        std::array<uint8_t, 16> tag{};

        cipher.encrypt_packet(42, plain_len, plain_body, enc_len, enc_body, tag);

        std::array<uint8_t, 4> dec_len{};
        cipher.crypt_length(42, enc_len, dec_len);
        ZT_ASSERT(dec_len == plain_len);

        std::array<uint8_t, 16> dec_body{};
        ZT_ASSERT(cipher.decrypt_packet(42, enc_len, enc_body, tag, dec_body));
        ZT_ASSERT(dec_body == plain_body);

        // Tamper 1 bit in tag -> must reject
        tag[7] ^= 0x80;
        ZT_ASSERT(!cipher.decrypt_packet(42, enc_len, enc_body, tag, dec_body));
    }
}

ZT_TEST(crypto_cng_hashes_and_aes) {
    // SHA-256("abc")
    const uint8_t abc[3] = {'a', 'b', 'c'};
    const auto h = zt::crypto::sha256(abc);
    const auto exp = arr_hex<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    ZT_ASSERT(h == exp);

    // AES-256-CTR roundtrip
    std::array<uint8_t, 32> key{};
    std::array<uint8_t, 16> iv{};
    ZT_ASSERT(zt::crypto::random_bytes(key));
    ZT_ASSERT(zt::crypto::random_bytes(iv));

    const std::string_view pt = "ZeroTerm AES-256-CTR streaming test payload 0123456789!";
    std::vector<uint8_t> ct(pt.size()), rt(pt.size());
    zt::crypto::Aes256Ctr enc, dec;
    ZT_ASSERT(enc.init(key, iv));
    ZT_ASSERT(dec.init(key, iv));
    ZT_ASSERT(enc.process(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pt.data()), pt.size()), ct));
    ZT_ASSERT(dec.process(ct, rt));
    ZT_ASSERT(std::memcmp(rt.data(), pt.data(), pt.size()) == 0);

    // AES-256-GCM roundtrip + AAD tamper detection
    zt::crypto::Aes256Gcm gcm;
    ZT_ASSERT(gcm.init(key));
    std::array<uint8_t, 12> nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    std::array<uint8_t, 4> aad{0, 0, 0, 55};
    std::array<uint8_t, 16> tag{};
    ZT_ASSERT(gcm.encrypt(nonce, aad, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pt.data()), pt.size()), ct, tag));
    ZT_ASSERT(gcm.decrypt(nonce, aad, ct, tag, rt));
    ZT_ASSERT(std::memcmp(rt.data(), pt.data(), pt.size()) == 0);

    aad[3] ^= 1;
    ZT_ASSERT(!gcm.decrypt(nonce, aad, ct, tag, rt));
}

ZT_TEST(crypto_openssh_ed25519_key_parser_and_wire_mpint) {
    // Verify SSH mpint encoding edge cases (RFC 4251 Section 5)
    {
        zt::ssh::WireWriter w;
        const uint8_t zero[4] = {0, 0, 0, 0};
        const uint8_t hi_bit[2] = {0x80, 0x01};
        const uint8_t lead_zero[3] = {0x00, 0x00, 0x7F};
        w.write_mpint_unsigned(zero);
        w.write_mpint_unsigned(hi_bit);
        w.write_mpint_unsigned(lead_zero);

        zt::ssh::WireReader r(w.span());
        std::span<const uint8_t> s0, s1, s2;
        ZT_ASSERT(r.read_bytes(s0) && s0.empty());
        ZT_ASSERT(r.read_bytes(s1) && s1.size() == 3 && s1[0] == 0x00 && s1[1] == 0x80 && s1[2] == 0x01);
        ZT_ASSERT(r.read_bytes(s2) && s2.size() == 1 && s2[0] == 0x7F);
    }

    // Build an in-memory OpenSSH v1 encrypted (bcrypt + aes256-ctr) Ed25519 key and verify loader decrypts it!
    const auto seed = arr_hex<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    std::array<uint8_t, 32> pub{};
    zt::crypto::ed25519_public_key(pub, seed);

    zt::ssh::WireWriter pub_blob;
    pub_blob.write_string("ssh-ed25519");
    pub_blob.write_bytes(pub);

    zt::ssh::WireWriter priv_plain;
    priv_plain.write_u32(0x12345678u);
    priv_plain.write_u32(0x12345678u);
    priv_plain.write_string("ssh-ed25519");
    priv_plain.write_bytes(pub);
    std::array<uint8_t, 64> sk64{};
    std::memcpy(sk64.data(), seed.data(), 32);
    std::memcpy(sk64.data() + 32, pub.data(), 32);
    priv_plain.write_bytes(sk64);
    priv_plain.write_string("test@zeroterm");
    uint8_t pad = 1;
    while (priv_plain.data().size() % 16 != 0) priv_plain.write_byte(pad++);

    const std::array<uint8_t, 16> salt{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    const uint32_t rounds = 2;
    std::array<uint8_t, 48> key_iv{};
    ZT_ASSERT(zt::crypto::bcrypt_pbkdf("super-secret-pass", salt, rounds, key_iv));

    std::vector<uint8_t> priv_enc(priv_plain.data().size());
    zt::crypto::Aes256Ctr ctr;
    ZT_ASSERT(ctr.init(std::span<const uint8_t, 32>(key_iv.data(), 32), std::span<const uint8_t, 16>(key_iv.data() + 32, 16)));
    ZT_ASSERT(ctr.process(priv_plain.span(), priv_enc));

    zt::ssh::WireWriter kdf_opts;
    kdf_opts.write_bytes(salt);
    kdf_opts.write_u32(rounds);

    zt::ssh::WireWriter container;
    static constexpr char kMagic[] = "openssh-key-v1";
    static_assert(sizeof(kMagic) == 15);
    container.write_raw(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(kMagic), sizeof(kMagic)));
    container.write_string("aes256-ctr");
    container.write_string("bcrypt");
    container.write_bytes(kdf_opts.span());
    container.write_u32(1);
    container.write_bytes(pub_blob.span());
    container.write_bytes(priv_enc);

    const std::string pem =
        "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
        zt::crypto::base64_encode(container.span(), true) +
        "\n-----END OPENSSH PRIVATE KEY-----\n";

    // Without passphrase -> NeedPassphrase
    auto r0 = zt::crypto::load_ssh_private_key_from_pem(pem);
    ZT_ASSERT_EQ(r0.status, zt::crypto::KeyLoadStatus::NeedPassphrase);

    // Wrong passphrase -> WrongPassphrase
    auto r1 = zt::crypto::load_ssh_private_key_from_pem(pem, "wrong-pass");
    ZT_ASSERT_EQ(r1.status, zt::crypto::KeyLoadStatus::WrongPassphrase);

    // Correct passphrase -> Ok and matching seed/pub/comment
    auto r2 = zt::crypto::load_ssh_private_key_from_pem(pem, "super-secret-pass");
    ZT_ASSERT_EQ(r2.status, zt::crypto::KeyLoadStatus::Ok);
    ZT_ASSERT(r2.key.has_value());
    ZT_ASSERT_EQ(r2.key->kind, zt::crypto::PrivateKeyKind::Ed25519);
    ZT_ASSERT(r2.key->ed_seed == seed);
    ZT_ASSERT(r2.key->ed_pub == pub);
    ZT_ASSERT_EQ(r2.key->comment, "test@zeroterm");
}

ZT_TEST(crypto_rsa_and_ecdsa_key_load_sign_verify) {
    // 1. Generate a real 2048-bit RSA key via CNG, pack into OpenSSH v1 & PKCS#1 PEM, load, sign & verify!
    {
        BCRYPT_ALG_HANDLE alg = nullptr;
        BCRYPT_KEY_HANDLE kh = nullptr;
        ZT_ASSERT(BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0)));
        ZT_ASSERT(BCRYPT_SUCCESS(BCryptGenerateKeyPair(alg, &kh, 2048, 0)));
        ZT_ASSERT(BCRYPT_SUCCESS(BCryptFinalizeKeyPair(kh, 0)));

        ULONG cb = 0;
        ZT_ASSERT(BCRYPT_SUCCESS(BCryptExportKey(kh, nullptr, BCRYPT_RSAPRIVATE_BLOB, nullptr, 0, &cb, 0)));
        std::vector<uint8_t> blob(cb);
        ZT_ASSERT(BCRYPT_SUCCESS(BCryptExportKey(kh, nullptr, BCRYPT_RSAPRIVATE_BLOB, blob.data(), cb, &cb, 0)));
        BCryptDestroyKey(kh);
        BCryptCloseAlgorithmProvider(alg, 0);

        const auto* hdr = reinterpret_cast<const BCRYPT_RSAKEY_BLOB*>(blob.data());
        size_t off = sizeof(BCRYPT_RSAKEY_BLOB);
        std::span<const uint8_t> exp(blob.data() + off, hdr->cbPublicExp); off += hdr->cbPublicExp;
        std::span<const uint8_t> mod(blob.data() + off, hdr->cbModulus);   off += hdr->cbModulus;
        std::span<const uint8_t> p1(blob.data() + off, hdr->cbPrime1);     off += hdr->cbPrime1;
        std::span<const uint8_t> p2(blob.data() + off, hdr->cbPrime2);

        // Build OpenSSH v1 ssh-rsa PEM
        zt::ssh::WireWriter pub_blob;
        pub_blob.write_string("ssh-rsa");
        pub_blob.write_mpint_unsigned(exp);
        pub_blob.write_mpint_unsigned(mod);

        zt::ssh::WireWriter priv;
        priv.write_u32(0xCAFEBABEu);
        priv.write_u32(0xCAFEBABEu);
        priv.write_string("ssh-rsa");
        priv.write_mpint_unsigned(mod);
        priv.write_mpint_unsigned(exp);
        priv.write_mpint_unsigned(exp); // dummy d (CNG derives from p, q)
        priv.write_mpint_unsigned(exp); // dummy iqmp
        priv.write_mpint_unsigned(p1);
        priv.write_mpint_unsigned(p2);
        priv.write_string("rsa@zeroterm");

        zt::ssh::WireWriter container;
        static constexpr char kMagic[] = "openssh-key-v1";
        static_assert(sizeof(kMagic) == 15);
        container.write_raw(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(kMagic), sizeof(kMagic)));
        container.write_string("none");
        container.write_string("none");
        container.write_string("");
        container.write_u32(1);
        container.write_bytes(pub_blob.span());
        container.write_bytes(priv.span());

        const std::string openssh_pem =
            "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
            zt::crypto::base64_encode(container.span(), true) +
            "\n-----END OPENSSH PRIVATE KEY-----\n";

        auto loaded = zt::crypto::load_ssh_private_key_from_pem(openssh_pem);
        ZT_ASSERT_EQ(loaded.status, zt::crypto::KeyLoadStatus::Ok);
        ZT_ASSERT(loaded.key.has_value());
        ZT_ASSERT_EQ(loaded.key->kind, zt::crypto::PrivateKeyKind::Rsa);
        ZT_ASSERT(loaded.key->ssh_pubkey_blob() == pub_blob.data());

        // Sign & verify with both rsa-sha2-256 and rsa-sha2-512
        const std::string_view msg = "ZeroTerm RSA-SHA2 auth challenge";
        const auto msg_span = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size());

        auto sig256 = zt::crypto::rsa_sign_pkcs1(
            loaded.key->rsa_n, loaded.key->rsa_e, loaded.key->rsa_p, loaded.key->rsa_q, msg_span, false);
        ZT_ASSERT(sig256.has_value());
        ZT_ASSERT(zt::crypto::rsa_verify_pkcs1(loaded.key->rsa_n, loaded.key->rsa_e, msg_span, *sig256, false));

        auto sig512 = zt::crypto::rsa_sign_pkcs1(
            loaded.key->rsa_n, loaded.key->rsa_e, loaded.key->rsa_p, loaded.key->rsa_q, msg_span, true);
        ZT_ASSERT(sig512.has_value());
        ZT_ASSERT(zt::crypto::rsa_verify_pkcs1(loaded.key->rsa_n, loaded.key->rsa_e, msg_span, *sig512, true));

        // Also test classic PKCS#1 ASN.1 DER ("-----BEGIN RSA PRIVATE KEY-----")
        auto der_int = [](std::span<const uint8_t> val) -> std::vector<uint8_t> {
            std::vector<uint8_t> out;
            out.push_back(0x02);
            const bool pad0 = !val.empty() && (val[0] & 0x80u) != 0;
            const size_t len = val.size() + (pad0 ? 1 : 0);
            if (len < 128) {
                out.push_back(static_cast<uint8_t>(len));
            } else if (len < 256) {
                out.push_back(0x81);
                out.push_back(static_cast<uint8_t>(len));
            } else {
                out.push_back(0x82);
                out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
                out.push_back(static_cast<uint8_t>(len & 0xFF));
            }
            if (pad0) out.push_back(0x00);
            out.insert(out.end(), val.begin(), val.end());
            return out;
        };
        std::vector<uint8_t> seq_body;
        const uint8_t zero1[1] = {0};
        for (const auto& part : {der_int(zero1), der_int(mod), der_int(exp), der_int(exp), der_int(p1), der_int(p2)}) {
            seq_body.insert(seq_body.end(), part.begin(), part.end());
        }
        std::vector<uint8_t> der_all;
        der_all.push_back(0x30);
        der_all.push_back(0x82);
        der_all.push_back(static_cast<uint8_t>((seq_body.size() >> 8) & 0xFF));
        der_all.push_back(static_cast<uint8_t>(seq_body.size() & 0xFF));
        der_all.insert(der_all.end(), seq_body.begin(), seq_body.end());

        const std::string pkcs1_pem =
            "-----BEGIN RSA PRIVATE KEY-----\n" +
            zt::crypto::base64_encode(der_all, true) +
            "\n-----END RSA PRIVATE KEY-----\n";
        auto pkcs1_loaded = zt::crypto::load_ssh_private_key_from_pem(pkcs1_pem);
        ZT_ASSERT_EQ(pkcs1_loaded.status, zt::crypto::KeyLoadStatus::Ok);
        ZT_ASSERT(pkcs1_loaded.key.has_value());
        auto sig_p1 = zt::crypto::rsa_sign_pkcs1(
            pkcs1_loaded.key->rsa_n, pkcs1_loaded.key->rsa_e,
            pkcs1_loaded.key->rsa_p, pkcs1_loaded.key->rsa_q, msg_span, false);
        ZT_ASSERT(sig_p1.has_value());
        ZT_ASSERT(zt::crypto::rsa_verify_pkcs1(pkcs1_loaded.key->rsa_n, pkcs1_loaded.key->rsa_e, msg_span, *sig_p1, false));
    }

    // 2. ECDSA P-256 sign & verify roundtrip
    {
        BCRYPT_ALG_HANDLE alg = nullptr;
        BCRYPT_KEY_HANDLE kh = nullptr;
        ZT_ASSERT(BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0)));
        ZT_ASSERT(BCRYPT_SUCCESS(BCryptGenerateKeyPair(alg, &kh, 256, 0)));
        ZT_ASSERT(BCRYPT_SUCCESS(BCryptFinalizeKeyPair(kh, 0)));

        ULONG cb = 0;
        ZT_ASSERT(BCRYPT_SUCCESS(BCryptExportKey(kh, nullptr, BCRYPT_ECCPRIVATE_BLOB, nullptr, 0, &cb, 0)));
        std::vector<uint8_t> blob(cb);
        ZT_ASSERT(BCRYPT_SUCCESS(BCryptExportKey(kh, nullptr, BCRYPT_ECCPRIVATE_BLOB, blob.data(), cb, &cb, 0)));
        BCryptDestroyKey(kh);
        BCryptCloseAlgorithmProvider(alg, 0);

        std::array<uint8_t, 32> qx{}, qy{}, d{};
        std::memcpy(qx.data(), blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), 32);
        std::memcpy(qy.data(), blob.data() + sizeof(BCRYPT_ECCKEY_BLOB) + 32, 32);
        std::memcpy(d.data(), blob.data() + sizeof(BCRYPT_ECCKEY_BLOB) + 64, 32);

        const std::string_view msg = "ZeroTerm ECDSA-P256 auth challenge";
        const auto msg_span = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
        auto sig = zt::crypto::ecdsa_p256_sign(qx, qy, d, msg_span);
        ZT_ASSERT(sig.has_value());
        ZT_ASSERT(zt::crypto::ecdsa_p256_verify(
            qx, qy, msg_span,
            std::span<const uint8_t, 32>(sig->data(), 32),
            std::span<const uint8_t, 32>(sig->data() + 32, 32)));
    }

    // 3. Real OpenSSH ssh-keygen interop check (if Windows built-in ssh-keygen.exe is available)
    {
        const auto tmp_dir = std::filesystem::temp_directory_path();
        const auto rsa_path = tmp_dir / L"zt_test_real_rsa";
        const auto rsa_enc_path = tmp_dir / L"zt_test_real_rsa_enc";
        const auto ed_path = tmp_dir / L"zt_test_real_ed25519";
        std::error_code ec;
        for (const auto& p : {rsa_path, rsa_enc_path, ed_path}) {
            std::filesystem::remove(p, ec);
            auto pubp = p; pubp += L".pub";
            std::filesystem::remove(pubp, ec);
        }

        const std::filesystem::path keygen = L"C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe";
        if (std::filesystem::exists(keygen)) {
            auto run_keygen = [](const std::string& cmd) -> int {
                return std::system(cmd.c_str());
            };
            const std::string p_rsa = zt::wide_to_utf8(rsa_path.wstring());
            const std::string p_rsa_enc = zt::wide_to_utf8(rsa_enc_path.wstring());
            const std::string p_ed = zt::wide_to_utf8(ed_path.wstring());

            if (run_keygen("C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe -q -t rsa -b 2048 -N \"\" -f \"" + p_rsa + "\"") == 0) {
                auto r = zt::crypto::load_ssh_private_key_file(p_rsa);
                ZT_ASSERT_EQ(r.status, zt::crypto::KeyLoadStatus::Ok);
                ZT_ASSERT(r.key.has_value());
                ZT_ASSERT_EQ(r.key->kind, zt::crypto::PrivateKeyKind::Rsa);
                const uint8_t msg[4] = {1, 2, 3, 4};
                auto sig = zt::crypto::rsa_sign_pkcs1(r.key->rsa_n, r.key->rsa_e, r.key->rsa_p, r.key->rsa_q, msg, true);
                ZT_ASSERT(sig.has_value());
                ZT_ASSERT(zt::crypto::rsa_verify_pkcs1(r.key->rsa_n, r.key->rsa_e, msg, *sig, true));
            }
            if (run_keygen("C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe -q -t rsa -b 2048 -N \"pass1234\" -f \"" + p_rsa_enc + "\"") == 0) {
                auto r_need = zt::crypto::load_ssh_private_key_file(p_rsa_enc);
                ZT_ASSERT_EQ(r_need.status, zt::crypto::KeyLoadStatus::NeedPassphrase);
                auto r_ok = zt::crypto::load_ssh_private_key_file(p_rsa_enc, "pass1234");
                ZT_ASSERT_EQ(r_ok.status, zt::crypto::KeyLoadStatus::Ok);
                ZT_ASSERT(r_ok.key.has_value());
                ZT_ASSERT_EQ(r_ok.key->kind, zt::crypto::PrivateKeyKind::Rsa);
            }
            if (run_keygen("C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe -q -t ed25519 -N \"\" -f \"" + p_ed + "\"") == 0) {
                auto r = zt::crypto::load_ssh_private_key_file(p_ed);
                ZT_ASSERT_EQ(r.status, zt::crypto::KeyLoadStatus::Ok);
                ZT_ASSERT(r.key.has_value());
                ZT_ASSERT_EQ(r.key->kind, zt::crypto::PrivateKeyKind::Ed25519);
                std::printf("  (verified real ssh-keygen RSA + encrypted RSA + Ed25519 keys!)\n");
            }
        }

        for (const auto& p : {rsa_path, rsa_enc_path, ed_path}) {
            std::filesystem::remove(p, ec);
            auto pubp = p; pubp += L".pub";
            std::filesystem::remove(pubp, ec);
        }
    }
}
