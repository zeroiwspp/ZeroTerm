#pragma once

#include "core/secure_string.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace zt::crypto {

// OpenSSH bcrypt_pbkdf (used to decrypt passphrase-protected OpenSSH private keys).
[[nodiscard]] bool bcrypt_pbkdf(
    std::string_view pass,
    std::span<const uint8_t> salt,
    uint32_t rounds,
    std::span<uint8_t> key_out);

enum class PrivateKeyKind : uint8_t {
    Ed25519,
    Rsa,
    EcdsaP256,
};

// Unified zero-dependency SSH private key container (wipes all secret material on destruction).
struct SshPrivateKey {
    PrivateKeyKind kind = PrivateKeyKind::Ed25519;
    std::string comment;

    // Ed25519 fields
    std::array<uint8_t, 32> ed_seed{};
    std::array<uint8_t, 32> ed_pub{};

    // RSA fields (big-endian unsigned integers, stripped of leading zeros)
    std::vector<uint8_t> rsa_n;
    std::vector<uint8_t> rsa_e;
    std::vector<uint8_t> rsa_p;
    std::vector<uint8_t> rsa_q;

    // ECDSA-P256 fields (32-byte big-endian coordinates & private scalar)
    std::array<uint8_t, 32> ec_qx{};
    std::array<uint8_t, 32> ec_qy{};
    std::array<uint8_t, 32> ec_d{};

    SshPrivateKey() = default;
    ~SshPrivateKey();
    SshPrivateKey(SshPrivateKey&&) noexcept;
    SshPrivateKey& operator=(SshPrivateKey&&) noexcept;
    SshPrivateKey(const SshPrivateKey&) = delete;
    SshPrivateKey& operator=(const SshPrivateKey&) = delete;

    void wipe() noexcept;

    // Returns SSH wire-encoded public key blob (e.g. string("ssh-ed25519")||..., string("ssh-rsa")||...).
    [[nodiscard]] std::vector<uint8_t> ssh_pubkey_blob() const;
};

enum class KeyLoadStatus : uint8_t {
    Ok,
    NeedPassphrase,
    WrongPassphrase,
    UnsupportedFormat,
    IoError,
};

struct KeyLoadResult {
    KeyLoadStatus status = KeyLoadStatus::IoError;
    std::optional<SshPrivateKey> key;
    std::string error;
};

// Parse an SSH private key in either:
//   - Modern OpenSSH format ("-----BEGIN OPENSSH PRIVATE KEY-----"):
//     ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256 (unencrypted or bcrypt-encrypted)
//   - Classic PEM PKCS#1 RSA format ("-----BEGIN RSA PRIVATE KEY-----", unencrypted)
[[nodiscard]] KeyLoadResult load_ssh_private_key_from_pem(
    std::string_view pem,
    std::optional<std::string_view> passphrase = std::nullopt);

[[nodiscard]] KeyLoadResult load_ssh_private_key_file(
    const std::string& path_utf8,
    std::optional<std::string_view> passphrase = std::nullopt);

// Native Windows SSH Authentication Agent client supporting BOTH:
//   - Windows OpenSSH Authentication Agent (\\.\pipe\openssh-ssh-agent)
//   - PuTTY Pageant (WM_COPYDATA + private user-DACL FileMapping IPC with SID verification)
enum class AgentSource : uint8_t {
    Unknown = 0,
    OpenSshPipe = 1,
    Pageant = 2,
};

struct AgentIdentity {
    std::vector<uint8_t> key_blob;
    std::string key_type;
    std::string comment;
    AgentSource source = AgentSource::Unknown;
};

// Security filter for SSH agent forwarding: only allows read-only list/sign opcodes (11, 13).
[[nodiscard]] bool agent_opcode_allowed_for_forwarding(uint8_t opcode) noexcept;

class WindowsSshAgent {
public:
    WindowsSshAgent() = default;
    ~WindowsSshAgent();
    WindowsSshAgent(const WindowsSshAgent&) = delete;
    WindowsSshAgent& operator=(const WindowsSshAgent&) = delete;

    [[nodiscard]] bool connect();
    void close() noexcept;
    [[nodiscard]] bool is_connected() const noexcept { return pipe_ != nullptr || has_pageant_; }
    [[nodiscard]] bool has_openssh_pipe() const noexcept { return pipe_ != nullptr; }
    [[nodiscard]] bool has_pageant() const noexcept { return has_pageant_; }

    [[nodiscard]] std::vector<AgentIdentity> list_identities();

    // Request a signature from the owning agent (OpenSSH pipe or Pageant).
    // Returns SSH wire signature blob (algorithm + raw sig).
    [[nodiscard]] std::optional<std::vector<uint8_t>> sign(
        std::span<const uint8_t> key_blob,
        std::span<const uint8_t> data,
        uint32_t flags = 0,
        AgentSource preferred = AgentSource::Unknown);

    // Handle a raw RFC draft-miller-ssh-agent request received on a forwarded auth-agent@openssh.com channel.
    // Strictly enforces read-only opcode allowlist (only REQUEST_IDENTITIES & SIGN_REQUEST permitted).
    void forward_request(std::span<const uint8_t> req, std::vector<uint8_t>& resp_out);

private:
    bool exchange_pipe(std::span<const uint8_t> req, std::vector<uint8_t>& resp);
    static bool detect_pageant_same_user() noexcept;
    static bool exchange_pageant(std::span<const uint8_t> req, std::vector<uint8_t>& resp);

    void* pipe_ = nullptr;
    bool has_pageant_ = false;
};

} // namespace zt::crypto
