#pragma once

#include "ssh/ssh_transport.hpp"

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace zt::ssh {

// RFC draft-ietf-secsh-filexfer-02 (SFTP Version 3) constants
namespace SftpMsg {
inline constexpr uint8_t Init          = 1;
inline constexpr uint8_t Version       = 2;
inline constexpr uint8_t Open          = 3;
inline constexpr uint8_t Close         = 4;
inline constexpr uint8_t Read          = 5;
inline constexpr uint8_t Write         = 6;
inline constexpr uint8_t Lstat         = 7;
inline constexpr uint8_t Fstat         = 8;
inline constexpr uint8_t Setstat       = 9;
inline constexpr uint8_t Fsetstat      = 10;
inline constexpr uint8_t Opendir       = 11;
inline constexpr uint8_t Readdir       = 12;
inline constexpr uint8_t Remove        = 13;
inline constexpr uint8_t Mkdir         = 14;
inline constexpr uint8_t Rmdir         = 15;
inline constexpr uint8_t Realpath      = 16;
inline constexpr uint8_t Stat          = 17;
inline constexpr uint8_t Rename        = 18;
inline constexpr uint8_t Status        = 101;
inline constexpr uint8_t Handle        = 102;
inline constexpr uint8_t Data          = 103;
inline constexpr uint8_t Name          = 104;
inline constexpr uint8_t Attrs         = 105;
} // namespace SftpMsg

namespace SftpStatus {
inline constexpr uint32_t Ok               = 0;
inline constexpr uint32_t Eof              = 1;
inline constexpr uint32_t NoSuchFile       = 2;
inline constexpr uint32_t PermissionDenied = 3;
inline constexpr uint32_t Failure          = 4;
inline constexpr uint32_t BadMessage       = 5;
inline constexpr uint32_t NoConnection     = 6;
inline constexpr uint32_t ConnectionLost   = 7;
inline constexpr uint32_t OpUnsupported    = 8;
} // namespace SftpStatus

namespace SftpAttrFlag {
inline constexpr uint32_t Size        = 0x00000001u;
inline constexpr uint32_t UidGid      = 0x00000002u;
inline constexpr uint32_t Permissions = 0x00000004u;
inline constexpr uint32_t AcModTime   = 0x00000008u;
inline constexpr uint32_t Extended    = 0x80000000u;
} // namespace SftpAttrFlag

namespace SftpOpenFlag {
inline constexpr uint32_t Read   = 0x00000001u;
inline constexpr uint32_t Write  = 0x00000002u;
inline constexpr uint32_t Append = 0x00000004u;
inline constexpr uint32_t Creat  = 0x00000008u;
inline constexpr uint32_t Trunc  = 0x00000010u;
inline constexpr uint32_t Excl   = 0x00000020u;
} // namespace SftpOpenFlag

struct SftpAttrs {
    uint32_t flags = 0;
    uint64_t size = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t permissions = 0;
    uint32_t atime = 0;
    uint32_t mtime = 0;

    [[nodiscard]] bool has_size() const noexcept { return (flags & SftpAttrFlag::Size) != 0; }
    [[nodiscard]] bool has_uidgid() const noexcept { return (flags & SftpAttrFlag::UidGid) != 0; }
    [[nodiscard]] bool has_perms() const noexcept { return (flags & SftpAttrFlag::Permissions) != 0; }
    [[nodiscard]] bool has_mtime() const noexcept { return (flags & SftpAttrFlag::AcModTime) != 0; }

    [[nodiscard]] bool is_dir() const noexcept { return has_perms() && ((permissions & 0170000u) == 0040000u); }
    [[nodiscard]] bool is_symlink() const noexcept { return has_perms() && ((permissions & 0170000u) == 0120000u); }
    [[nodiscard]] bool is_regular() const noexcept { return has_perms() && ((permissions & 0170000u) == 0100000u); }

    [[nodiscard]] std::string format_owner() const;
    [[nodiscard]] std::string format_permissions() const;
};

struct SftpEntry {
    std::string name;
    std::string longname;
    std::string owner_name; // Resolved user name (from server longname)
    std::string group_name; // Resolved group name (from server longname)
    SftpAttrs attrs{};
    bool is_dir = false;
    bool is_symlink = false;
    bool symlink_to_dir = false;

    [[nodiscard]] bool navigable() const noexcept { return is_dir || symlink_to_dir; }
    // Returns resolved "user:group" when available, falling back cleanly to numeric "uid:gid".
    [[nodiscard]] std::string display_owner() const;
};

struct SftpJumpTarget {
    std::string user;
    std::string host;
    uint16_t port = 0;      // 0 = use bastion's default / ~/.ssh/config Port
    std::string sudo_user;  // Optional non-interactive sudo -n -u <sudo_user>
};

// Security & path helpers (pure, unit-tested)
[[nodiscard]] bool sftp_parse_jump_target(std::string_view spec, SftpJumpTarget& out);
[[nodiscard]] std::string sftp_format_jump_target(const SftpJumpTarget& t);
[[nodiscard]] std::string sftp_build_sudo_exec_cmd(std::string_view sudo_user);
[[nodiscard]] std::optional<std::string> sftp_detect_target_from_title(
    std::string_view title,
    std::string_view current_host,
    std::string_view current_user = {});
[[nodiscard]] bool sftp_parse_longname_owner(
    std::string_view longname,
    std::string& owner_out,
    std::string& group_out);
[[nodiscard]] bool sftp_is_safe_entry_name(std::string_view name) noexcept;
[[nodiscard]] std::string sftp_sanitize_windows_filename(std::string_view name);
[[nodiscard]] std::string sftp_join_remote_path(std::string_view dir, std::string_view name);
[[nodiscard]] std::string sftp_parent_remote_path(std::string_view path);
[[nodiscard]] std::string sftp_format_size(uint64_t bytes);
[[nodiscard]] std::string sftp_format_mtime(uint32_t epoch_sec);
[[nodiscard]] std::string sftp_status_description(uint32_t code, std::string_view server_msg);

// Build POSIX ustar (+ PAX 'x' extended header when path > 100 bytes or size >= 8 GiB) tar header blocks.
[[nodiscard]] std::vector<uint8_t> sftp_make_tar_header_blocks(
    std::string_view entry_path,
    uint64_t size,
    uint32_t mode,
    uint32_t mtime,
    bool is_dir,
    std::string_view uname = {},
    std::string_view gname = {});

// Stream-oriented RFC SFTP packet framer with strict DoS bounds.
class SftpPacketStream {
public:
    static constexpr uint32_t kMaxPacketBytes = 262144; // 256 KiB hard ceiling

    void reset() noexcept { buf_.clear(); }
    void push(std::span<const uint8_t> bytes);

    enum class PopResult : uint8_t {
        NeedMore,
        PacketReady,
        ProtocolError,
    };

    [[nodiscard]] PopResult pop(std::vector<uint8_t>& packet_out, std::string& err_out);

    // Build a framed SFTP packet: [u32 length][payload].
    [[nodiscard]] static std::vector<uint8_t> frame(std::span<const uint8_t> payload);

    // Parse SFTP v3 ATTRS block from WireReader (with strict bounds on extended attrs).
    [[nodiscard]] static bool parse_attrs(class WireReader& rd, SftpAttrs& out);

private:
    std::vector<uint8_t> buf_;
};

// Progress callback: (bytes_done, total_bytes)
using SftpProgressFn = std::function<void(uint64_t done, uint64_t total)>;

// RFC draft-ietf-secsh-filexfer-02 (SFTP v3) client multiplexed over an active SshTransport.
class SftpClient {
public:
    static constexpr uint32_t kTransferChunkBytes = 32768; // Universal RFC-safe 32 KiB chunk
    static constexpr size_t kMaxDirEntries = 50000;
    static constexpr size_t kMaxHandleBytes = 256;

    SftpClient() = default;

    [[nodiscard]] bool is_ready() const noexcept { return ready_; }
    [[nodiscard]] uint32_t negotiated_version() const noexcept { return server_version_; }
    [[nodiscard]] const std::string& jump_target() const noexcept { return jump_target_; }
    [[nodiscard]] bool used_sudo() const noexcept { return used_sudo_; }

    void set_direct_identity(std::string host, std::string user) noexcept {
        direct_host_ = std::move(host);
        direct_user_ = std::move(user);
    }

    void reset() noexcept {
        ready_ = false;
        server_version_ = 0;
        stream_.reset();
    }

    // Set/clear the active SFTP jump target (empty = direct host; e.g. "user@hostB", "sudo:uc4", or "user@hostB!uc4").
    // Closes any currently open SFTP channel so the next operation opens on the new target.
    void set_jump_target(SshTransport& transport, std::string target) noexcept {
        if (jump_target_ != target) {
            close(transport);
            jump_target_ = std::move(target);
            used_sudo_ = false;
        }
    }

    // Open multiplexed SFTP subsystem channel (or jumped ssh -s sftp channel) and complete INIT/VERSION.
    [[nodiscard]] bool init(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::stop_token st,
        std::string& err_out);

    void close(SshTransport& transport) noexcept;

    // Feed unsolicited SFTP bytes arriving during idle shell polling.
    void feed_rx(std::span<const uint8_t> bytes) { stream_.push(bytes); }

    [[nodiscard]] bool realpath(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view path,
        std::string& resolved_out,
        std::stop_token st,
        std::string& err_out);

    [[nodiscard]] bool stat_path(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view path,
        bool follow_symlinks,
        SftpAttrs& attrs_out,
        std::stop_token st,
        std::string& err_out);

    [[nodiscard]] bool list_dir(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view path,
        std::vector<SftpEntry>& entries_out,
        std::stop_token st,
        std::string& err_out);

    [[nodiscard]] bool mkdir(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view path,
        std::stop_token st,
        std::string& err_out);

    [[nodiscard]] bool remove_file(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view path,
        std::stop_token st,
        std::string& err_out);

    [[nodiscard]] bool rmdir(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view path,
        std::stop_token st,
        std::string& err_out);

    [[nodiscard]] bool rename(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view old_path,
        std::string_view new_path,
        std::stop_token st,
        std::string& err_out);

    // Streaming chunked file download (deletes partial local file on error/cancel).
    [[nodiscard]] bool download_file(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view remote_path,
        const std::wstring& local_wpath,
        const SftpProgressFn& on_progress,
        const std::atomic<bool>& cancel_flag,
        std::stop_token st,
        std::string& err_out);

    // Recursive folder download (preserves subfolder hierarchy; skips symlinks for safety).
    [[nodiscard]] bool download_dir(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view remote_dir,
        const std::wstring& local_dest_dir,
        const SftpProgressFn& on_progress,
        const std::atomic<bool>& cancel_flag,
        std::stop_token st,
        std::string& err_out,
        size_t* files_downloaded_out = nullptr);

    // Recursive folder download directly into a POSIX ustar/PAX .tar archive (zero external deps).
    [[nodiscard]] bool download_dir_as_tar(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view remote_dir,
        std::string_view archive_root_name,
        const std::wstring& local_tar_wpath,
        const SftpProgressFn& on_progress,
        const std::atomic<bool>& cancel_flag,
        std::stop_token st,
        std::string& err_out,
        size_t* files_archived_out = nullptr);

    // Streaming chunked file upload with 4-in-flight pipelining.
    [[nodiscard]] bool upload_file(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        const std::wstring& local_wpath,
        std::string_view remote_path,
        const SftpProgressFn& on_progress,
        const std::atomic<bool>& cancel_flag,
        std::stop_token st,
        std::string& err_out);

private:
    uint32_t next_id() noexcept {
        uint32_t id = ++req_id_;
        if (id == 0) id = ++req_id_;
        return id;
    }

    bool send_sftp_packet(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::span<const uint8_t> payload,
        std::stop_token st,
        std::string& err_out);

    bool recv_sftp_packet(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::vector<uint8_t>& pkt_out,
        int timeout_ms,
        std::stop_token st,
        std::string& err_out,
        const std::atomic<bool>* cancel_flag = nullptr);

    bool expect_status_ok(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        uint32_t expected_id,
        std::stop_token st,
        std::string& err_out,
        int timeout_ms = 60000,
        const std::atomic<bool>* cancel_flag = nullptr);

    bool try_open_and_handshake(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::string_view exec_cmd,
        bool request_agent_forward,
        std::stop_token st,
        std::string& err_out);

    void close_remote_handle(
        SshTransport& transport,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::span<const uint8_t> handle,
        std::stop_token st) noexcept;

    bool ready_ = false;
    bool used_sudo_ = false;
    uint32_t server_version_ = 0;
    uint32_t req_id_ = 0;
    std::string direct_host_;
    std::string direct_user_;
    std::string last_ssh_host_;
    std::string last_ssh_user_;
    std::string jump_target_;
    SftpPacketStream stream_;
};

} // namespace zt::ssh
