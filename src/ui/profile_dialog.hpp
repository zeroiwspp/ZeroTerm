#pragma once

#include "config/config.hpp"
#include "core/secure_string.hpp"
#include "security/known_hosts.hpp"

#include <windows.h>

#include <optional>
#include <string_view>

namespace zt::ui {

// Modal dark-themed Secret Prompt (password or key passphrase).
// Stores input directly in SecureString (never touches Win32 EDIT buffers) and wipes on cancel/close.
[[nodiscard]] std::optional<SecureString> show_secret_prompt(
    HWND owner,
    std::string_view title,
    std::string_view message,
    bool allow_remember,
    bool& remember_out,
    const ColorPalette& colors);

// Modal dark-themed Strict Host Key Verification dialog (TOFU prompt or MITM mismatch warning).
// Returns true ONLY if the user explicitly confirms trust.
[[nodiscard]] bool show_host_key_dialog(
    HWND owner,
    const HostKeyInfo& info,
    const ColorPalette& colors);

} // namespace zt::ui
