#pragma once

#include "core/secure_string.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace zt {

enum class SecretKind : uint8_t {
    Password,
    KeyPassphrase,
};

// Stores and retrieves SSH secrets using the native Windows Credential Manager
// (DPAPI-backed, encrypted per Windows user profile — never plaintext on disk).
class CredentialStore {
public:
    [[nodiscard]] static std::wstring make_target_name(std::string_view profile_id, SecretKind kind);

    [[nodiscard]] static bool save_secret(
        std::string_view profile_id,
        SecretKind kind,
        std::string_view username,
        const SecureString& secret);

    [[nodiscard]] static std::optional<SecureString> load_secret(
        std::string_view profile_id,
        SecretKind kind);

    [[nodiscard]] static bool has_secret(
        std::string_view profile_id,
        SecretKind kind);

    static bool delete_secret(
        std::string_view profile_id,
        SecretKind kind);

    static void delete_all_for_profile(std::string_view profile_id);
};

} // namespace zt
