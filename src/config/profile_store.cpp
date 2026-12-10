#include "config/profile_store.hpp"
#include "config/toml_mini.hpp"
#include "core/secure_string.hpp"
#include "crypto/cng.hpp"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace zt {

const char* auth_method_to_string(AuthMethod m) noexcept {
    switch (m) {
    case AuthMethod::Agent: return "agent";
    case AuthMethod::PublicKey: return "key";
    case AuthMethod::Password: return "password";
    case AuthMethod::Auto:
    default: return "auto";
    }
}

AuthMethod auth_method_from_string(std::string_view s) noexcept {
    if (s == "agent") return AuthMethod::Agent;
    if (s == "key" || s == "publickey") return AuthMethod::PublicKey;
    if (s == "password") return AuthMethod::Password;
    return AuthMethod::Auto;
}

ProfileStore::ProfileStore(std::filesystem::path path) : path_(std::move(path)) {}

std::string ProfileStore::generate_id() {
    uint8_t bytes[12]{};
    (void)crypto::random_bytes(bytes);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string id;
    id.reserve(24);
    for (uint8_t b : bytes) {
        id.push_back(kHex[b >> 4]);
        id.push_back(kHex[b & 0x0F]);
    }
    return id;
}

bool ProfileStore::load(std::string* error_out) {
    profiles_.clear();
    if (!std::filesystem::exists(path_)) {
        return true;
    }

    std::ifstream in(path_, std::ios::binary);
    if (!in) {
        if (error_out) *error_out = "Unable to open profiles.toml";
        return false;
    }
    std::ostringstream oss;
    oss << in.rdbuf();

    auto parsed = toml::parse(oss.str());
    if (!parsed.ok) {
        if (error_out) *error_out = parsed.error;
        return false;
    }

    if (const auto* arr = toml::find_array(parsed.root, "profiles")) {
        for (const auto& elem : *arr) {
            const auto* tbl = elem.as_table();
            if (!tbl) continue;

            SshProfile p;
            p.id = std::string(toml::find_string(*tbl, "id").value_or(""));
            if (p.id.empty()) p.id = generate_id();
            p.name = std::string(toml::find_string(*tbl, "name").value_or(""));
            p.host = std::string(toml::find_string(*tbl, "host").value_or(""));
            p.port = static_cast<uint16_t>(std::clamp<int64_t>(toml::find_int(*tbl, "port").value_or(22), 1, 65535));
            p.username = std::string(toml::find_string(*tbl, "username").value_or(""));
            p.auth_method = auth_method_from_string(toml::find_string(*tbl, "auth_method").value_or("auto"));
            p.key_path = std::string(toml::find_string(*tbl, "key_path").value_or(""));
            p.group = std::string(toml::find_string(*tbl, "group").value_or(""));
            p.color_tag = std::string(toml::find_string(*tbl, "color_tag").value_or(""));
            p.keepalive_sec = static_cast<int>(std::clamp<int64_t>(toml::find_int(*tbl, "keepalive_sec").value_or(30), 0, 600));
            p.strict_host_key = toml::find_bool(*tbl, "strict_host_key").value_or(true);
            p.forward_agent = toml::find_bool(*tbl, "forward_agent").value_or(false);
            p.jump_host = std::string(toml::find_string(*tbl, "jump_host").value_or(""));

            if (!p.host.empty()) {
                if (p.name.empty()) p.name = p.host;
                profiles_.push_back(std::move(p));
            }
        }
    }
    refresh_secret_flags();
    return true;
}

bool ProfileStore::save(std::string* error_out) const {
    std::error_code ec;
    if (path_.has_parent_path()) {
        std::filesystem::create_directories(path_.parent_path(), ec);
    }

    // Atomic write via temporary file + MoveFileExW
    std::filesystem::path tmp = path_;
    tmp += L".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            if (error_out) *error_out = "Failed to open temporary profiles file for writing";
            return false;
        }
        out << "# ZeroTerm SSH Profiles (secrets are stored encrypted in Windows Credential Manager)\n\n";
        for (const auto& p : profiles_) {
            out << "[[profiles]]\n";
            out << "id = " << toml::quote_string(p.id) << "\n";
            out << "name = " << toml::quote_string(p.name) << "\n";
            out << "host = " << toml::quote_string(p.host) << "\n";
            out << "port = " << p.port << "\n";
            out << "username = " << toml::quote_string(p.username) << "\n";
            out << "auth_method = " << toml::quote_string(auth_method_to_string(p.auth_method)) << "\n";
            if (!p.key_path.empty()) out << "key_path = " << toml::quote_string(p.key_path) << "\n";
            if (!p.group.empty()) out << "group = " << toml::quote_string(p.group) << "\n";
            if (!p.color_tag.empty()) out << "color_tag = " << toml::quote_string(p.color_tag) << "\n";
            out << "keepalive_sec = " << p.keepalive_sec << "\n";
            out << "strict_host_key = " << (p.strict_host_key ? "true" : "false") << "\n";
            if (p.forward_agent) out << "forward_agent = true\n";
            if (!p.jump_host.empty()) out << "jump_host = " << toml::quote_string(p.jump_host) << "\n";
            out << "\n";
            // Deliberately NEVER writes passwords or passphrases to TOML!
        }
        out.flush();
        if (!out) {
            if (error_out) *error_out = "Failed to flush profiles file";
            return false;
        }
    }

    if (!MoveFileExW(tmp.c_str(), path_.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        if (error_out) *error_out = "Atomic replace of profiles.toml failed";
        return false;
    }
    return true;
}

const SshProfile* ProfileStore::find_by_id(std::string_view id) const noexcept {
    for (const auto& p : profiles_) {
        if (p.id == id) return &p;
    }
    return nullptr;
}

const SshProfile* ProfileStore::find_by_name(std::string_view name) const noexcept {
    for (const auto& p : profiles_) {
        if (p.name == name) return &p;
    }
    return nullptr;
}

std::vector<SshProfile> ProfileStore::resolve_jump_chain(
    const SshProfile& target,
    bool enforce_strict_host_key) const {
    std::vector<SshProfile> rev_hops;
    std::vector<std::string> visited;
    if (!target.id.empty()) visited.push_back(target.id);
    if (!target.name.empty()) visited.push_back(target.name);

    auto already_visited = [&](std::string_view key) {
        if (key.empty()) return false;
        return std::find(visited.begin(), visited.end(), key) != visited.end();
    };

    std::string cur_jump = target.jump_host;
    for (int depth = 0; depth < 5 && !cur_jump.empty(); ++depth) {
        if (already_visited(cur_jump)) break;
        visited.push_back(cur_jump);

        if (const SshProfile* found = find_by_id(cur_jump)) {
            if (already_visited(found->name) && !found->name.empty() && found->name != cur_jump) break;
            SshProfile hop = *found;
            if (enforce_strict_host_key) hop.strict_host_key = true;
            if (!hop.name.empty()) visited.push_back(hop.name);
            cur_jump = hop.jump_host;
            rev_hops.push_back(std::move(hop));
            continue;
        }
        if (const SshProfile* found = find_by_name(cur_jump)) {
            if (already_visited(found->id) && !found->id.empty() && found->id != cur_jump) break;
            SshProfile hop = *found;
            if (enforce_strict_host_key) hop.strict_host_key = true;
            if (!hop.id.empty()) visited.push_back(hop.id);
            cur_jump = hop.jump_host;
            rev_hops.push_back(std::move(hop));
            continue;
        }

        // Inline ProxyJump spec: [user@]host[:port]
        SshProfile hop;
        hop.name = cur_jump;
        hop.auth_method = AuthMethod::Auto;
        hop.strict_host_key = true;
        std::string_view sv = cur_jump;
        if (const size_t at = sv.find('@'); at != std::string_view::npos) {
            hop.username = std::string(sv.substr(0, at));
            sv = sv.substr(at + 1);
        }
        if (const size_t colon = sv.rfind(':'); colon != std::string_view::npos && sv.find(':') == colon) {
            hop.host = std::string(sv.substr(0, colon));
            try {
                hop.port = static_cast<uint16_t>(std::clamp(std::stoi(std::string(sv.substr(colon + 1))), 1, 65535));
            } catch (...) {
                hop.port = 22;
            }
        } else {
            hop.host = std::string(sv);
        }
        if (!hop.host.empty()) {
            rev_hops.push_back(std::move(hop));
        }
        break;
    }

    std::reverse(rev_hops.begin(), rev_hops.end());
    return rev_hops;
}

SshProfile& ProfileStore::upsert(
    SshProfile profile,
    const std::optional<SecureString>& password,
    const std::optional<SecureString>& passphrase) {
    if (profile.id.empty()) {
        profile.id = generate_id();
    }
    if (profile.name.empty()) {
        profile.name = profile.host;
    }

    if (password.has_value()) {
        (void)CredentialStore::save_secret(profile.id, SecretKind::Password, profile.username, *password);
    }
    if (passphrase.has_value()) {
        (void)CredentialStore::save_secret(profile.id, SecretKind::KeyPassphrase, profile.username, *passphrase);
    }

    profile.has_saved_password = CredentialStore::has_secret(profile.id, SecretKind::Password);
    profile.has_saved_passphrase = CredentialStore::has_secret(profile.id, SecretKind::KeyPassphrase);

    for (auto& existing : profiles_) {
        if (existing.id == profile.id) {
            existing = std::move(profile);
            return existing;
        }
    }
    profiles_.push_back(std::move(profile));
    return profiles_.back();
}

bool ProfileStore::remove(std::string_view id) {
    auto it = std::find_if(profiles_.begin(), profiles_.end(), [&](const SshProfile& p) {
        return p.id == id;
    });
    if (it == profiles_.end()) return false;
    CredentialStore::delete_all_for_profile(id);
    profiles_.erase(it);
    return true;
}

void ProfileStore::refresh_secret_flags() {
    for (auto& p : profiles_) {
        p.has_saved_password = CredentialStore::has_secret(p.id, SecretKind::Password);
        p.has_saved_passphrase = CredentialStore::has_secret(p.id, SecretKind::KeyPassphrase);
    }
}

std::vector<SshProfile> ProfileStore::import_openssh_config() {
    std::vector<SshProfile> discovered;
    wchar_t user_profile[MAX_PATH]{};
    const DWORD n = GetEnvironmentVariableW(L"USERPROFILE", user_profile, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return discovered;

    std::filesystem::path ssh_cfg = std::filesystem::path(user_profile) / L".ssh" / L"config";
    std::ifstream in(ssh_cfg);
    if (!in) return discovered;

    SshProfile cur;
    bool in_host = false;

    auto flush = [&]() {
        if (in_host && !cur.host.empty() && cur.name.find('*') == std::string::npos) {
            cur.id = generate_id();
            cur.group = "OpenSSH";
            discovered.push_back(cur);
        }
        cur = SshProfile{};
        in_host = false;
    };

    std::string line;
    while (std::getline(in, line)) {
        const size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        const size_t first = line.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) continue;
        const size_t last = line.find_last_not_of(" \t\r\n");
        std::string_view sv(line.data() + first, last - first + 1);

        const size_t sep = sv.find_first_of(" \t=");
        if (sep == std::string_view::npos) continue;
        std::string key(sv.substr(0, sep));
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });

        size_t val_start = sv.find_first_not_of(" \t=", sep);
        if (val_start == std::string_view::npos) continue;
        std::string val(sv.substr(val_start));

        if (key == "host") {
            flush();
            if (val.find('*') == std::string::npos && val.find('?') == std::string::npos) {
                cur.name = val;
                cur.host = val;
                in_host = true;
            }
        } else if (in_host) {
            if (key == "hostname") {
                cur.host = val;
            } else if (key == "user") {
                cur.username = val;
            } else if (key == "port") {
                try {
                    cur.port = static_cast<uint16_t>(std::clamp(std::stoi(val), 1, 65535));
                } catch (...) {}
            } else if (key == "identityfile") {
                if (!val.empty() && val.front() == '~') {
                    val = wide_to_utf8(user_profile) + val.substr(1);
                }
                cur.key_path = val;
                cur.auth_method = AuthMethod::PublicKey;
            } else if (key == "forwardagent") {
                std::string vlow = val;
                std::transform(vlow.begin(), vlow.end(), vlow.begin(), [](unsigned char c) {
                    return static_cast<char>(std::tolower(c));
                });
                cur.forward_agent = (vlow == "yes" || vlow == "true");
            } else if (key == "proxyjump") {
                std::string vlow = val;
                std::transform(vlow.begin(), vlow.end(), vlow.begin(), [](unsigned char c) {
                    return static_cast<char>(std::tolower(c));
                });
                if (vlow != "none" && !val.empty()) {
                    // Use first jump entry if comma-separated
                    const size_t comma = val.find(',');
                    cur.jump_host = (comma == std::string::npos) ? val : val.substr(0, comma);
                }
            }
        }
    }
    flush();
    return discovered;
}

} // namespace zt
