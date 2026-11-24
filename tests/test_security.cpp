#include "test_harness.hpp"

#include "core/secure_string.hpp"
#include "crypto/cng.hpp"
#include "crypto/openssh_key.hpp"
#include "security/credential_store.hpp"
#include "security/known_hosts.hpp"

#include <array>
#include <filesystem>
#include <fstream>

ZT_TEST(security_secure_string_wipe) {
    zt::SecureString s("my-top-secret-pass");
    ZT_ASSERT(!s.empty());
    ZT_ASSERT_EQ(s.size(), 18u);
    s.append("-extra-\xE4\xB8\xAD");
    ZT_ASSERT_EQ(s.view(), "my-top-secret-pass-extra-\xE4\xB8\xAD");
    s.pop_back_utf8(); // Removes full 3-byte UTF-8 codepoint
    ZT_ASSERT_EQ(s.view(), "my-top-secret-pass-extra-");
    s.pop_back_utf8();
    ZT_ASSERT_EQ(s.view(), "my-top-secret-pass-extra");
    s.wipe();
    ZT_ASSERT(s.empty());
    ZT_ASSERT_EQ(s.size(), 0u);
}

ZT_TEST(security_credential_store_roundtrip) {
    const std::string test_id = "zeroterm_unit_test_ephemeral_9f8e7d";
    zt::CredentialStore::delete_all_for_profile(test_id);

    zt::SecureString secret("P@ssw0rd!ZeroTermTest");
    if (!zt::CredentialStore::save_secret(test_id, zt::SecretKind::Password, "testuser", secret)) {
        const DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED || err == ERROR_NO_SUCH_LOGON_SESSION) {
            std::printf("  (note: Windows Credential Manager unavailable in restricted token, err=%lu)\n",
                        static_cast<unsigned long>(err));
            return;
        }
        ZT_ASSERT(false);
    }
    ZT_ASSERT(zt::CredentialStore::has_secret(test_id, zt::SecretKind::Password));

    auto loaded = zt::CredentialStore::load_secret(test_id, zt::SecretKind::Password);
    ZT_ASSERT(loaded.has_value());
    ZT_ASSERT_EQ(loaded->view(), "P@ssw0rd!ZeroTermTest");

    ZT_ASSERT(zt::CredentialStore::delete_secret(test_id, zt::SecretKind::Password));
    ZT_ASSERT(!zt::CredentialStore::has_secret(test_id, zt::SecretKind::Password));
}

ZT_TEST(security_known_hosts_tofu_mitm_and_hashed) {
    const auto tmp = std::filesystem::temp_directory_path() / L"zeroterm_test_known_hosts";
    std::error_code ec;
    std::filesystem::remove(tmp, ec);

    const std::array<uint8_t, 16> blob1{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const std::array<uint8_t, 16> blob2{9, 9, 9, 9, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

    // 1. Unknown host -> TOFU
    auto r1 = zt::KnownHosts::inspect_server_key(tmp, "prod.example.com", 22, "ssh-ed25519", blob1);
    ZT_ASSERT_EQ(r1.status, zt::HostKeyStatus::Unknown);
    ZT_ASSERT(r1.sha256_fingerprint.starts_with("SHA256:"));

    // 2. Trust & save -> Known
    std::string err;
    ZT_ASSERT(zt::KnownHosts::trust_and_save(tmp, "prod.example.com", 22, "ssh-ed25519", blob1, err));
    auto r2 = zt::KnownHosts::inspect_server_key(tmp, "prod.example.com", 22, "ssh-ed25519", blob1);
    ZT_ASSERT_EQ(r2.status, zt::HostKeyStatus::Known);

    // 3. Different key for same host -> Changed (MITM warning!)
    auto r3 = zt::KnownHosts::inspect_server_key(tmp, "prod.example.com", 22, "ssh-ed25519", blob2);
    ZT_ASSERT_EQ(r3.status, zt::HostKeyStatus::Changed);

    // 4. Non-standard port uses [host]:port
    ZT_ASSERT(zt::KnownHosts::trust_and_save(tmp, "prod.example.com", 2222, "ssh-ed25519", blob2, err));
    auto r4 = zt::KnownHosts::inspect_server_key(tmp, "prod.example.com", 2222, "ssh-ed25519", blob2);
    ZT_ASSERT_EQ(r4.status, zt::HostKeyStatus::Known);

    // 5. Hashed |1|salt|hmac_sha1 entry support
    const std::array<uint8_t, 20> salt{1,3,5,7,9,11,13,15,17,19,2,4,6,8,10,12,14,16,18,20};
    const std::string_view hashed_host = "secret.internal";
    const auto mac = zt::crypto::hmac_sha1(
        salt, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(hashed_host.data()), hashed_host.size()));
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::app);
        out << "|1|" << zt::crypto::base64_encode(salt) << "|" << zt::crypto::base64_encode(mac)
            << " ssh-ed25519 " << zt::crypto::base64_encode(blob1) << "\n";
    }
    auto r5 = zt::KnownHosts::inspect_server_key(tmp, "secret.internal", 22, "ssh-ed25519", blob1);
    ZT_ASSERT_EQ(r5.status, zt::HostKeyStatus::Known);

    std::filesystem::remove(tmp, ec);
}

ZT_TEST(security_agent_forwarding_opcode_allowlist) {
    // Only read-only list (11) and sign (13) are permitted over forwarded agent channels
    ZT_ASSERT(zt::crypto::agent_opcode_allowed_for_forwarding(11));
    ZT_ASSERT(zt::crypto::agent_opcode_allowed_for_forwarding(13));

    const uint8_t blocked[] = {0, 1, 5, 12, 14, 17, 18, 19, 20, 21, 22, 23, 25, 26, 27, 255};
    for (uint8_t op : blocked) {
        ZT_ASSERT(!zt::crypto::agent_opcode_allowed_for_forwarding(op));
    }

    // Verify WindowsSshAgent::forward_request actively rejects blocked opcodes with SSH_AGENT_FAILURE (5)
    zt::crypto::WindowsSshAgent agent;
    std::vector<uint8_t> resp;

    agent.forward_request({}, resp);
    ZT_ASSERT_EQ(resp.size(), size_t{1});
    ZT_ASSERT_EQ(resp[0], uint8_t{5});

    for (uint8_t op : {uint8_t{17}, uint8_t{18}, uint8_t{19}, uint8_t{22}, uint8_t{25}, uint8_t{27}}) {
        const std::array<uint8_t, 5> fake_req{op, 0, 0, 0, 0};
        agent.forward_request(fake_req, resp);
        ZT_ASSERT_EQ(resp.size(), size_t{1});
        ZT_ASSERT_EQ(resp[0], uint8_t{5});
    }
}
