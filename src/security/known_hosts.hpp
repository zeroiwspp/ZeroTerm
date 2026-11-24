#pragma once

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>

namespace zt {

enum class HostKeyStatus : uint8_t {
  Known,   // Matches known_hosts exactly
  Unknown, // First time connecting (TOFU prompt required)
  Changed, // MISMATCH! Possible MITM attack — warn strongly & reject by default
  FoundOther, // Different key algorithm found for this host
  Error,      // Verification failed
};

struct HostKeyInfo {
  HostKeyStatus status = HostKeyStatus::Error;
  std::string host;
  uint16_t port = 22;
  std::string key_type;
  std::string sha256_fingerprint; // "SHA256:..."
  std::string error_message;
};

// Native OpenSSH known_hosts verifier (plain, [host]:port, and |1| HMAC-SHA1
// hashed entries).
class KnownHosts {
public:
  [[nodiscard]] static std::string format_host_pattern(std::string_view host,
                                                       uint16_t port);

  [[nodiscard]] static std::string
  fingerprint_sha256(std::span<const uint8_t> raw_pubkey_blob);

  [[nodiscard]] static HostKeyInfo
  inspect_server_key(const std::filesystem::path &known_hosts_file,
                     std::string_view host, uint16_t port,
                     std::string_view key_type,
                     std::span<const uint8_t> raw_pubkey_blob);

  [[nodiscard]] static bool trust_and_save(
      const std::filesystem::path &known_hosts_file, std::string_view host,
      uint16_t port, std::string_view key_type,
      std::span<const uint8_t> raw_pubkey_blob, std::string &error_out);
};

} // namespace zt
