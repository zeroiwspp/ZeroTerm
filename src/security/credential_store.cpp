#include "security/credential_store.hpp"

#include <windows.h>
#include <wincred.h>

#include <vector>

namespace zt {

std::wstring CredentialStore::make_target_name(std::string_view profile_id, SecretKind kind) {
    std::string target = "ZeroTerm:profile:";
    target.append(profile_id);
    target.append(kind == SecretKind::Password ? ":password" : ":passphrase");
    return utf8_to_wide(target);
}

bool CredentialStore::save_secret(
    std::string_view profile_id,
    SecretKind kind,
    std::string_view username,
    const SecureString& secret) {
    if (profile_id.empty()) return false;
    if (secret.empty()) {
        return delete_secret(profile_id, kind);
    }

    std::wstring target = make_target_name(profile_id, kind);
    std::wstring user_w = utf8_to_wide(username);

    // Copy secret bytes into temporary mutable buffer for CREDENTIALW, then wipe
    std::vector<BYTE> blob(secret.size());
    std::memcpy(blob.data(), secret.c_str(), secret.size());

    CREDENTIALW cred{};
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = target.data();
    cred.CredentialBlobSize = static_cast<DWORD>(blob.size());
    cred.CredentialBlob = blob.data();
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
    cred.UserName = user_w.empty() ? nullptr : user_w.data();

    const BOOL ok = CredWriteW(&cred, 0);
    SecureZeroMemory(blob.data(), blob.size());
    return ok == TRUE;
}

std::optional<SecureString> CredentialStore::load_secret(
    std::string_view profile_id,
    SecretKind kind) {
    if (profile_id.empty()) return std::nullopt;

    std::wstring target = make_target_name(profile_id, kind);
    PCREDENTIALW cred = nullptr;
    if (!CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &cred) || !cred) {
        return std::nullopt;
    }

    SecureString result;
    if (cred->CredentialBlob && cred->CredentialBlobSize > 0) {
        result.assign(std::string_view(
            reinterpret_cast<const char*>(cred->CredentialBlob),
            static_cast<size_t>(cred->CredentialBlobSize)));
        SecureZeroMemory(cred->CredentialBlob, cred->CredentialBlobSize);
    }
    CredFree(cred);
    return result;
}

bool CredentialStore::has_secret(std::string_view profile_id, SecretKind kind) {
    if (profile_id.empty()) return false;
    std::wstring target = make_target_name(profile_id, kind);
    PCREDENTIALW cred = nullptr;
    if (!CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &cred) || !cred) {
        return false;
    }
    const bool present = cred->CredentialBlobSize > 0;
    if (cred->CredentialBlob && cred->CredentialBlobSize > 0) {
        SecureZeroMemory(cred->CredentialBlob, cred->CredentialBlobSize);
    }
    CredFree(cred);
    return present;
}

bool CredentialStore::delete_secret(std::string_view profile_id, SecretKind kind) {
    if (profile_id.empty()) return false;
    std::wstring target = make_target_name(profile_id, kind);
    const BOOL ok = CredDeleteW(target.c_str(), CRED_TYPE_GENERIC, 0);
    return ok == TRUE || GetLastError() == ERROR_NOT_FOUND;
}

void CredentialStore::delete_all_for_profile(std::string_view profile_id) {
    (void)delete_secret(profile_id, SecretKind::Password);
    (void)delete_secret(profile_id, SecretKind::KeyPassphrase);
}

} // namespace zt
