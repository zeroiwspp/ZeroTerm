<p align="center">
  <img src="ZeroTermV1.png" alt="ZeroTerm" width="96" />
</p>

<h1 align="center">ZeroTerm</h1>
<h2 align="center">Zero bloat. Zero telemetry. Zero bullshit.</h2>

<p align="center">
  <strong>A fast, standalone, zero-dependency native Windows SSH, SFTP &amp; local terminal client.</strong><br/>
  Written in modern C++20 directly on Win32, Direct2D/DirectWrite, Windows CNG, and ConPTY — compiles to a single ~1.1 MB portable <code>.exe</code> with no external runtime dependencies.
</p>

---

## Features

### Native SSH-2 & Authentication
- **Modern cryptography only** — `curve25519-sha256` key exchange with Strict KEX (`kex-strict-c-v00@openssh.com`, CVE-2023-48795 Terrapin mitigation), `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes256-ctr` + `hmac-sha2-256-etm` / `hmac-sha2-256` / `hmac-sha2-512`, automatic periodic rekeying, and host-key pinning across rekeys.
- **Host key verification** — `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-512`, and `rsa-sha2-256` with OpenSSH `known_hosts` support (including `|1|` hashed hosts), TOFU trust prompt, and hard MITM change warnings.
- **Flexible authentication**:
  - **SSH Agents**: Native **Windows OpenSSH Agent** (`\\.\pipe\openssh-ssh-agent`) and **PuTTY Pageant** (`WM_COPYDATA` + current-user-only DACL shared memory with SID verification).
  - **Private key files**: OpenSSH `ed25519`, `ecdsa-sha2-nistp256`, and `rsa` (unencrypted or `bcrypt_pbkdf`-encrypted) plus PKCS#1 PEM RSA.
  - **Password & keyboard-interactive**: Optional encrypted persistence via **Windows Credential Manager (DPAPI)** — plaintext secrets are never written to disk.
- **Hardened SSH Agent Forwarding** — Opt-in per profile (`Forward Agent`), multiplexed over `auth-agent@openssh.com` with a strict read-only opcode allowlist (`REQUEST_IDENTITIES` and `SIGN_REQUEST` only; add/remove/lock/extension opcodes are blocked).
- **OpenSSH config import** — One-click import from `~/.ssh/config` (including `Host`, `HostName`, `User`, `Port`, `IdentityFile`, and `ForwardAgent`).

### Built-in SFTP Browser
- Multiplexed RFC 4254 **SFTP v3** channel over your active SSH connection — zero extra login round-trips.
- Resizable right-side drawer with **Name**, **Size**, **Owner** (`user:group` / `uid:gid`), **Perms**, and **Modified** columns — all column widths are draggable (double-click any divider to reset).
- Drag-and-drop files straight from Windows Explorer to upload, plus download, new folder, rename, delete, hidden-file toggle, live filter, and transfer progress bar.

### Local Shells, Tabs, Split Panes & Workspaces
- **Local ConPTY shells** — Built-in **PowerShell** (auto-detects PowerShell 7 `pwsh.exe`, falls back to Windows PowerShell 5) and **Command Prompt** (`cmd.exe`). Right-click `+` for quick launch.
- **Multi-pane & multi-window workspace** — Split horizontally or vertically, drag tabs or pane headers to reorder, merge into splits, or tear off into new windows.
- **Saved Sessions** — Snapshot full tab layouts, split trees, local/SSH panes, and open SFTP paths into named workspaces with smart startup restore (auto-launches when 1 session or a pinned `★` default exists; otherwise prompts you to choose).

### GPU-Accelerated UI & Terminal Emulation
- **Direct2D + DirectWrite renderer** — Crisp ClearType text, 24-bit TrueColor, 256-color & 16-color palettes, wide/UTF-8 glyphs, lossless VT soft-reflow on resize, and draggable overlay scrollbars per pane.
- **Modern Windows 11 chrome** — Frameless custom title bar with integrated tabs, rounded corners, transparent clear & live GPU Gaussian blur backdrops (`0–60 px`), 6 built-in dark themes (GitHub Dark, Tokyo Night, Catppuccin Mocha, Nord, Dracula, Midnight OLED), and optional local blurred background wallpapers.
- **Theme-matched dialogs** — Native dark Direct2D modals for host key verification and password/passphrase prompts.

---

## Security Architecture

- **Zero third-party dependencies** — Only the C++20 STL and built-in Windows OS DLLs (`d2d1`, `dwrite`, `dwmapi`, `bcrypt`, `ws2_32`, `advapi32`, etc.); Release builds use the static CRT (`/MT`) so `ZeroTerm.exe` can be copied and run anywhere on Windows 10/11.
- **Memory hygiene** — Passwords, passphrases, KEX secrets, and Pageant IPC buffers are wiped with `SecureZeroMemory` immediately after use.
- **Safe defaults** — Strict host key checking is on by default; remote OSC 52 clipboard writes and SSH agent forwarding are off by default; SFTP path sanitization prevents directory traversal.

---

## Building from Source

### Prerequisites
- Windows 10/11 (x64)
- **Visual Studio 2022** with the **Desktop development with C++** workload (MSVC v143 + Windows SDK)
- **CMake 3.25+** and **Ninja**

### Build & Run Tests

Open a **x64 Native Tools Command Prompt for VS 2022** (or initialize `vcvars64.bat`):

```powershell
# Configure & build Release (standalone single-file ZeroTerm.exe)
cmake --preset release
cmake --build --preset release
ctest --preset release

# Or Debug
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

The standalone Release executable is produced at:

```text
build\release\ZeroTerm.exe
```

---

## Configuration & Storage

All user data lives under `%APPDATA%\ZeroTerm\`:

| File | Purpose |
| :--- | :--- |
| `config.toml` | Appearance, font, backdrop, wallpaper, terminal, SSH defaults, colors, and keybinds |
| `profiles.toml` | Saved SSH profiles (metadata only — passwords/passphrases are stored in Windows Credential Manager) |
| `sessions.toml` | Saved multi-tab / split-pane workspace layouts |
| `known_hosts` | Trusted SSH server host keys (OpenSSH format) |

See [config/zeroterm.example.toml](config/zeroterm.example.toml) for a full configuration reference.

---

## Default Keyboard Shortcuts

| Action | Shortcut |
| :--- | :--- |
| Open Profiles & Connections | `Ctrl+Shift+P` |
| Open Settings | `Ctrl+,` |
| Duplicate Active Tab | `Ctrl+Shift+D` |
| Split Pane Right | `Ctrl+Shift+E` |
| Split Pane Down | `Ctrl+Shift+O` |
| New Window | `Ctrl+Shift+N` |
| Close Active Pane / Tab | `Ctrl+Shift+W` |
| Next / Previous Tab | `Ctrl+Tab` / `Ctrl+Shift+Tab` |
| Copy / Paste | `Ctrl+Shift+C` / `Ctrl+Shift+V` |
| Font Size Increase / Decrease / Reset | `Ctrl+=` / `Ctrl+-` / `Ctrl+0` |
| Reload `config.toml` | `Ctrl+Shift+R` |

All shortcuts can be customized under `[keybinds]` in `config.toml`.

---

## Project Layout

```text
ZeroTerm/
├── assets/          # Multi-resolution Windows app icon (ZeroTerm.ico)
├── config/          # Example configuration (zeroterm.example.toml)
├── src/
│   ├── core/        # UTF-8, SPSC ring buffer, SecureString, core types
│   ├── crypto/      # Curve25519, Ed25519, ChaCha20-Poly1305, CNG AES/RSA/ECDSA, OpenSSH keys & agents
│   ├── ssh/         # SSH-2 transport, channel multiplexing, SFTP v3 client, session worker
│   ├── pty/         # Windows ConPTY backend (PowerShell / CMD)
│   ├── vt/          # VT100/xterm parser & reflowing terminal buffer
│   ├── security/    # Windows Credential Manager & known_hosts
│   ├── config/      # Mini TOML parser, AppConfig, ProfileStore, SessionStore
│   └── ui/          # Direct2D renderer, split-pane tree, Settings, SFTP drawer, dark dialogs
└── tests/           # Self-contained zero-dependency unit test suite (29 tests)
```

---

## Disclaimer

The layout has been inspired by tabby. This project is not associated with the tabby project in any way.
