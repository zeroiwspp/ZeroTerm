#pragma once

#include "core/secure_string.hpp"
#include "security/credential_store.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace zt {

enum class ProfileKind : uint8_t {
    Ssh = 0,
    PowerShell = 1,
    Cmd = 2,
};

enum class AuthMethod : uint8_t {
    Auto = 0,     // Try ssh-agent -> public key -> password/kbd-interactive
    Agent = 1,    // OpenSSH agent only
    PublicKey = 2,// Explicit identity key file (optional encrypted passphrase in CredStore)
    Password = 3, // Password (saved in Windows Credential Manager or prompted)
};

[[nodiscard]] const char* auth_method_to_string(AuthMethod m) noexcept;
[[nodiscard]] AuthMethod auth_method_from_string(std::string_view s) noexcept;

struct SshProfile {
    ProfileKind kind = ProfileKind::Ssh;
    std::string id;        // Unique stable identifier (used as key in Windows Credential Manager)
    std::string name;      // Display name (e.g., "Prod API")
    std::string host;      // Hostname or IP
    uint16_t port = 22;
    std::string username;
    AuthMethod auth_method = AuthMethod::Auto;
    std::string key_path;  // Optional path to private key (e.g. ~/.ssh/id_ed25519)
    std::string group;     // Optional folder/tag (e.g. "Production", "Homelab")
    std::string color_tag; // Optional hex accent color (e.g. "#FF7B72")
    int keepalive_sec = 30;
    bool strict_host_key = true;
    bool forward_agent = false; // Opt-in SSH agent forwarding (OpenSSH Agent / Pageant), OFF by default for security
    std::string jump_host;      // Optional ProxyJump bastion: saved profile ID/name OR "user@host[:port]"

    // Runtime-queried flags (never persisted as secrets in TOML)
    bool has_saved_password = false;
    bool has_saved_passphrase = false;

    [[nodiscard]] bool is_local() const noexcept { return kind != ProfileKind::Ssh; }

    [[nodiscard]] static SshProfile make_powershell() {
        SshProfile p;
        p.kind = ProfileKind::PowerShell;
        p.name = "PowerShell";
        p.host = "local";
        p.color_tag = "#58A6FF";
        return p;
    }

    [[nodiscard]] static SshProfile make_cmd() {
        SshProfile p;
        p.kind = ProfileKind::Cmd;
        p.name = "Command Prompt";
        p.host = "local";
        p.color_tag = "#8B949E";
        return p;
    }
};

// Manages SSH profiles:
//   - Non-secret metadata persisted atomically in profiles.toml
//   - Passwords & key passphrases stored exclusively in Windows Credential Manager (DPAPI)
class ProfileStore {
public:
    explicit ProfileStore(std::filesystem::path path);

    [[nodiscard]] bool load(std::string* error_out = nullptr);
    [[nodiscard]] bool save(std::string* error_out = nullptr) const;

    [[nodiscard]] const std::vector<SshProfile>& profiles() const noexcept { return profiles_; }
    [[nodiscard]] const SshProfile* find_by_id(std::string_view id) const noexcept;
    [[nodiscard]] const SshProfile* find_by_name(std::string_view name) const noexcept;

    // Resolve target.jump_host (supporting multi-hop chains A -> B -> C with cycle detection, max 5 hops)
    // into an outer-to-inner list of intermediate bastion profiles.
    [[nodiscard]] std::vector<SshProfile> resolve_jump_chain(
        const SshProfile& target,
        bool enforce_strict_host_key = false) const;

    // Insert or update a profile (assigns a unique ID if empty).
    // If password / passphrase is provided, stores it securely in Windows Credential Manager.
    // Pass std::nullopt to keep existing saved secret untouched; pass empty SecureString to clear it.
    SshProfile& upsert(
        SshProfile profile,
        const std::optional<SecureString>& password = std::nullopt,
        const std::optional<SecureString>& passphrase = std::nullopt);

    // Removes profile AND deletes any associated secrets from Windows Credential Manager.
    bool remove(std::string_view id);

    // Refresh has_saved_password / has_saved_passphrase flags from Windows Credential Manager.
    void refresh_secret_flags();

    // Parse ~/.ssh/config and return discovered Host entries (does not overwrite existing profiles).
    [[nodiscard]] static std::vector<SshProfile> import_openssh_config();

    [[nodiscard]] static std::string generate_id();

private:
    std::filesystem::path path_;
    std::vector<SshProfile> profiles_;
};

} // namespace zt
