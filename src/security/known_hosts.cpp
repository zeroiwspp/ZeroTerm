#include "security/known_hosts.hpp"
#include "crypto/cng.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace zt {

namespace {

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

bool match_hashed_host(std::string_view pattern, std::string_view candidate) {
    // Format: |1|<base64_salt>|<base64_hmac_sha1>
    if (!pattern.starts_with("|1|")) return false;
    const size_t sep = pattern.find('|', 3);
    if (sep == std::string_view::npos) return false;
    const std::string_view salt_b64 = pattern.substr(3, sep - 3);
    const std::string_view hash_b64 = pattern.substr(sep + 1);

    auto salt = crypto::base64_decode(salt_b64);
    auto expected = crypto::base64_decode(hash_b64);
    if (!salt || !expected || expected->size() != 20) return false;

    const auto actual = crypto::hmac_sha1(
        *salt,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(candidate.data()), candidate.size()));
    return crypto::constant_time_equal(actual, *expected);
}

bool host_pattern_matches(std::string_view host_field, std::string_view host, uint16_t port) {
    const std::string host_lower = to_lower_ascii(host);
    const std::string bracketed = "[" + host_lower + "]:" + std::to_string(port);

    size_t start = 0;
    while (start < host_field.size()) {
        size_t comma = host_field.find(',', start);
        if (comma == std::string_view::npos) comma = host_field.size();
        const std::string_view token = host_field.substr(start, comma - start);
        start = comma + 1;

        if (token.empty() || token.front() == '!') continue;

        if (token.starts_with("|1|")) {
            if (port == 22 && match_hashed_host(token, host_lower)) return true;
            if (match_hashed_host(token, bracketed)) return true;
        } else {
            const std::string tok_lower = to_lower_ascii(token);
            if (port == 22 && tok_lower == host_lower) return true;
            if (tok_lower == bracketed) return true;
        }
    }
    return false;
}

} // namespace

std::string KnownHosts::format_host_pattern(std::string_view host, uint16_t port) {
    const std::string lower = to_lower_ascii(host);
    if (port == 22) {
        return lower;
    }
    return "[" + lower + "]:" + std::to_string(port);
}

std::string KnownHosts::fingerprint_sha256(std::span<const uint8_t> raw_pubkey_blob) {
    const auto digest = crypto::sha256(raw_pubkey_blob);
    return "SHA256:" + crypto::base64_encode(digest, false);
}

HostKeyInfo KnownHosts::inspect_server_key(
    const std::filesystem::path& known_hosts_file,
    std::string_view host,
    uint16_t port,
    std::string_view key_type,
    std::span<const uint8_t> raw_pubkey_blob) {
    HostKeyInfo info;
    info.host = std::string(host);
    info.port = port;
    info.key_type = std::string(key_type);
    info.sha256_fingerprint = fingerprint_sha256(raw_pubkey_blob);

    if (raw_pubkey_blob.empty() || host.empty()) {
        info.status = HostKeyStatus::Error;
        info.error_message = "Empty server host key or hostname.";
        return info;
    }

    if (!std::filesystem::exists(known_hosts_file)) {
        info.status = HostKeyStatus::Unknown;
        return info;
    }

    std::ifstream in(known_hosts_file, std::ios::binary);
    if (!in) {
        info.status = HostKeyStatus::Error;
        info.error_message = "Unable to open known_hosts file.";
        return info;
    }

    bool saw_host_same_type_mismatch = false;
    bool saw_host_other_type = false;

    std::string line;
    while (std::getline(in, line)) {
        // Strip CR and leading whitespace
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        const size_t first = line.find_first_not_of(" \t");
        if (first == std::string::npos || line[first] == '#') continue;

        std::string_view sv(line.data() + first, line.size() - first);
        // Skip optional @cert-authority / @revoked markers
        if (sv.front() == '@') continue;

        const size_t sp1 = sv.find_first_of(" \t");
        if (sp1 == std::string_view::npos) continue;
        const std::string_view hosts_col = sv.substr(0, sp1);

        const size_t t_start = sv.find_first_not_of(" \t", sp1);
        if (t_start == std::string_view::npos) continue;
        const size_t sp2 = sv.find_first_of(" \t", t_start);
        if (sp2 == std::string_view::npos) continue;
        const std::string_view type_col = sv.substr(t_start, sp2 - t_start);

        const size_t k_start = sv.find_first_not_of(" \t", sp2);
        if (k_start == std::string_view::npos) continue;
        const size_t sp3 = sv.find_first_of(" \t", k_start);
        const std::string_view key_b64 = (sp3 == std::string_view::npos)
            ? sv.substr(k_start)
            : sv.substr(k_start, sp3 - k_start);

        if (!host_pattern_matches(hosts_col, host, port)) {
            continue;
        }

        auto decoded = crypto::base64_decode(key_b64);
        if (!decoded) continue;

        if (type_col == key_type) {
            if (crypto::constant_time_equal(*decoded, raw_pubkey_blob)) {
                info.status = HostKeyStatus::Known;
                return info;
            }
            saw_host_same_type_mismatch = true;
        } else {
            saw_host_other_type = true;
        }
    }

    if (saw_host_same_type_mismatch) {
        info.status = HostKeyStatus::Changed;
        info.error_message =
            "HOST KEY HAS CHANGED! Someone could be intercepting this connection (MITM attack), "
            "or the server was reinstalled.";
    } else if (saw_host_other_type) {
        info.status = HostKeyStatus::FoundOther;
        info.error_message =
            "A different key type already exists for this host in known_hosts.";
    } else {
        info.status = HostKeyStatus::Unknown;
    }
    return info;
}

bool KnownHosts::trust_and_save(
    const std::filesystem::path& known_hosts_file,
    std::string_view host,
    uint16_t port,
    std::string_view key_type,
    std::span<const uint8_t> raw_pubkey_blob,
    std::string& error_out) {
    std::error_code ec;
    if (known_hosts_file.has_parent_path()) {
        std::filesystem::create_directories(known_hosts_file.parent_path(), ec);
    }

    std::ofstream out(known_hosts_file, std::ios::binary | std::ios::app);
    if (!out) {
        error_out = "Unable to open known_hosts for writing.";
        return false;
    }

    out << format_host_pattern(host, port)
        << ' ' << key_type
        << ' ' << crypto::base64_encode(raw_pubkey_blob, true)
        << '\n';
    out.flush();
    if (!out) {
        error_out = "Failed to flush known_hosts entry.";
        return false;
    }
    return true;
}

} // namespace zt
