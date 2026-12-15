# Changelog

All notable changes to **ZeroTerm** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [0.3.0] — 2026-12-15

### Fixed
- **SSH Agent Forwarding channel leak under heavy Ansible runs**: Fixed half-closed `auth-agent@openssh.com` channels leaking on `SSH_MSG_CHANNEL_EOF` (previously filling all 16 channel slots after ~16 hosts and permanently breaking `ssh-add -l` / agent auth until reconnect). ZeroTerm now completes the RFC 4254 `EOF` + `CLOSE` handshake immediately once queued agent replies drain.
- **High-concurrency agent forwarding reliability**: Raised the concurrent `auth-agent@openssh.com` channel cap from `16` to `128`, added automatic single-shot reconnect/retry when a cached Windows `openssh-ssh-agent` named pipe resets, and hardened Pageant `REQUEST_IDENTITIES` timeouts (`SMTO_NORMAL`, 10s) for parallel Ansible fork bursts.

---

## [0.2.0] — 2026-12-10

### Added
- **Jumped-Host SFTP (Live Hop & `ProxyJump`)**
  - **Profile Jump Host (`ProxyJump`)**: Configure any saved profile as a bastion in the Profile Editor (or import `ProxyJump` directly from `~/.ssh/config`) to connect end-to-end encrypted over RFC 4254 `direct-tcpip` tunnels — including multi-hop chains (`A → B → C`) with cycle protection and per-hop `known_hosts` verification.
  - **Live SFTP Hop**: When jumping manually to another host in the terminal (`ssh user@hostB`), click the auto-detected **`↗ Hop SFTP`** banner (from OSC terminal titles) or click the SFTP header host pill to hop SFTP directly to `user@host[:port]` via your forwarded agent — and click **`↩ Direct`** anytime to snap back.
  - **Non-Interactive `sudo -u` SFTP Support**: Seamlessly switch SFTP to service accounts reached via `sudo -u <user> -i` on both direct and jumped hosts (strictly governed by `/etc/sudoers` via non-interactive `sudo -n`, landing straight in the target user's home directory; also supports explicit `sudo:<user>` and `user@host!<sudo_user>` target syntax).
- **SFTP Right-Click Context Menu — Folder Download & `.tar` Archive**
  - Right-click any folder in the SFTP drawer to **Download Folder...** (recursive folder download via native Windows folder picker) or **Download as `.tar` Archive...** (streams the remote tree directly into a zero-dependency POSIX `ustar` + PAX `.tar` archive preserving directory layout, permissions, owner/group names, timestamps, and paths > 100 chars).
  - Also supports right-clicking files and folders for quick **Open**, **Download**, **Rename**, and **Delete**, with live progress and responsive Cancel.
- **OS Background Transparency (Windows 11 Glass)**
  - Added **Transparent background (OS backdrop)** toggle, **Backdrop style** dropdown (**Windows 11 Mica**, **Windows 11 Mica Alt**, **Windows 11 Acrylic**, and **Clear (No Blur)**), and **Background opacity** (`0%–100%`) under **Settings → Appearance**.
  - Native DWM Mica / Mica Alt / Acrylic modes keep terminal text 100% crisp and opaque while letting your Windows desktop wallpaper or live blurred background shine through.
- **Terminal & UI Quality-of-Life**
  - **Scroll to bottom on paste**: New toggle under **Settings → Terminal → Clipboard & Selection** (enabled by default) that immediately snaps the viewport back to the live prompt when pasting while scrolled up.
  - **Shift+Click selection extension**: Hold **Shift** and click above or below an existing selection (or prior click anchor) — even across scrollback — to extend the selection cleanly without deselecting your marked text.
  - **Auto-fading status toasts**: SFTP hop/switch status messages and Settings notification banners (e.g. `~/.ssh/config` import, profile saved/deleted, session saved) now smoothly fade out automatically instead of staying permanently pinned.

### Fixed
- **Idle SSH disconnects on password prompts (e.g. NetApp ONTAP via bastion)**: Fixed `poll_channel()` / `pump_tunnel_packet()` blocking for 5 seconds and timing out with `"Timed out waiting for server data."` whenever a single transport-level packet (`SSH_MSG_IGNORE`, `SSH_MSG_GLOBAL_REQUEST`, `SSH_MSG_PING`, or `SSH_MSG_KEXINIT`) arrived on an idle session; also added OpenSSH `SSH_MSG_PING` / `SSH_MSG_PONG` (`192`/`193`) handling.
- **Multi-GB SFTP transfer cancellations (~1 GiB rekey)**: Fixed mid-session RFC 4253 §7.1/§9 SSH rekeying during heavy SFTP transfers by safely buffering in-flight channel packets received while waiting for server `SSH_MSG_KEXINIT` and replaying them in FIFO order right after `NEWKEYS`, skipping interleaved `IGNORE`/`DEBUG`/`UNIMPLEMENTED` packets during KEX, and raising SFTP chunk timeouts to 60s with immediate Cancel responsiveness.
- **SFTP `"No such file"` after closing & reopening drawer**: Closing the SFTP drawer while hopped or sudo-switched now closes the remote SFTP channel cleanly while preserving the active jump/sudo target so reopening reconnects to the exact same host, user, and directory.

---

## [0.1.1] — 2026-11-25

### Added
- **Interactive Click-to-Record Hotkeys**: Click any shortcut pill in **Settings → Hotkeys** to record a new keybind live, complete with smart conflict detection (**Swap**, **Reassign & Unbind Other**, **Cancel**), reserved-chord validation, and **Reset All to Defaults**.
- **Alternate Scroll Mode (`CSI ? 1007 h/l`)**: Mouse wheel scrolling now works seamlessly inside alternate-screen terminal apps (`vim`, `nano`, `less`, `man`, `git diff`, etc.).

### Fixed
- Centered button, stepper, and badge text consistently across Settings, SFTP, and terminal chrome.

---

## [0.1.0] — 2026-11-24

### Added
- **Initial release of ZeroTerm**: Standalone ~1.1 MB zero-dependency native C++20 Windows SSH-2, SFTP v3, and local ConPTY (`pwsh` / `cmd`) terminal client.
- Modern SSH-2 cryptography (`curve25519-sha256` with Strict KEX, `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes256-ctr`), `known_hosts` TOFU/MITM verification, Windows OpenSSH Agent & PuTTY Pageant authentication, read-only SSH Agent Forwarding, and DPAPI Credential Manager integration.
- Built-in multiplexed SFTP v3 drawer with drag-and-drop uploads, draggable column dividers, inline mkdir/rename/delete, and progress bar.
- Direct2D/DirectWrite GPU renderer with frameless Windows 11 tabs, split panes, drag-and-drop pane/tab rearrangement, saved workspace sessions, draggable scrollbars, 6 dark themes, and local blurred background images.
- Comprehensive `README.md` and automated unit test suite.
