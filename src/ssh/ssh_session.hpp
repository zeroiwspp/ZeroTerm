#pragma once

#include "config/profile_store.hpp"
#include "core/ring_buffer.hpp"
#include "core/secure_string.hpp"
#include "security/known_hosts.hpp"
#include "ssh/sftp_client.hpp"
#include "ssh/ssh_transport.hpp"

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace zt {

enum class SessionState : uint8_t {
    Idle,
    Connecting,
    Authenticating,
    Connected,
    Disconnected,
    Error,
};

struct SftpEvent {
    enum class Kind : uint8_t {
        DirListing,
        TransferProgress,
        TransferDone,
        Status,
        Error,
        Closed,
    };
    Kind kind = Kind::Status;
    std::string path;
    std::string message;
    std::string jump_target; // Empty = direct host, non-empty = jumped SFTP target (e.g. "user@hostB")
    std::vector<ssh::SftpEntry> entries;
    uint64_t bytes_done = 0;
    uint64_t bytes_total = 0;
    bool is_upload = false;
};

struct SshCallbacks {
    // Called on the SSH worker thread when new PTY bytes are ready in rx_ring().
    std::function<void()> on_data_ready;

    // Called on state transitions (Connecting / Connected / Disconnected / Error).
    std::function<void(SessionState, std::string_view message)> on_state_changed;

    // Called on the SSH worker thread with SFTP directory listings / transfer progress / errors.
    std::function<void(SftpEvent)> on_sftp_event;

    // Strict host key verification callback (blocking on worker thread until UI responds).
    // Return true ONLY if the user explicitly trusts this key.
    std::function<bool(const HostKeyInfo& info)> on_verify_host_key;

    // Prompt user for password or key passphrase (blocking on worker thread).
    // Returns std::nullopt if cancelled; sets save_in_cred_store if user checked "Remember".
    std::function<std::optional<SecureString>(
        std::string_view prompt_title,
        std::string_view prompt_message,
        bool allow_remember,
        bool& save_in_cred_store)> on_secret_prompt;
};

class SshSession {
public:
    SshSession();
    ~SshSession();

    SshSession(const SshSession&) = delete;
    SshSession& operator=(const SshSession&) = delete;

    void connect(
        const SshProfile& profile,
        std::string term_type,
        int cols,
        int rows,
        int connect_timeout_sec,
        std::string known_hosts_file,
        SshCallbacks callbacks,
        std::vector<SshProfile> jump_chain = {});

    void disconnect();

    // Thread-safe enqueue of keyboard/mouse input to send over the SSH channel.
    void send(std::string_view bytes);

    // Thread-safe PTY window resize request (SIGWINCH).
    void resize(int cols, int rows);

    // Thread-safe multiplexed SFTP operations (executed on the SSH worker thread).
    void sftp_list_dir(std::string remote_path);
    void sftp_set_jump_target(std::string target);
    void sftp_close();
    void sftp_download(std::string remote_path, std::wstring local_wpath);
    void sftp_download_dir(std::string remote_dir, std::wstring local_dest_dir);
    void sftp_download_dir_as_tar(std::string remote_dir, std::string archive_root_name, std::wstring local_tar_wpath);
    void sftp_upload(std::wstring local_wpath, std::string remote_path);
    void sftp_mkdir(std::string remote_path);
    void sftp_delete(std::string remote_path, bool is_dir);
    void sftp_rename(std::string old_path, std::string new_path);
    void sftp_cancel_transfer() noexcept { sftp_cancel_.store(true, std::memory_order_release); }

    // Consumer (UI thread) drains incoming PTY bytes from this lock-free ring buffer.
    [[nodiscard]] size_t drain_rx(std::span<uint8_t> out) noexcept {
        return rx_ring_.read(out);
    }

    [[nodiscard]] SessionState state() const noexcept {
        return state_.load(std::memory_order_acquire);
    }

    [[nodiscard]] const SshProfile& profile() const noexcept { return profile_; }

private:
    void worker_main(
        std::stop_token st,
        std::string term_type,
        int init_cols,
        int init_rows,
        int connect_timeout_sec,
        std::string known_hosts_file,
        std::vector<SshProfile> jump_chain);

    void set_state(SessionState s, std::string_view msg = {});
    bool authenticate(
        ssh::SshTransport& transport,
        const SshProfile& prof,
        std::stop_token st,
        std::string& err_out);
    bool connect_verify_and_auth(
        ssh::SshTransport& transport,
        ssh::SshTransport* via_jump,
        const SshProfile& prof,
        int connect_timeout_sec,
        const std::string& known_hosts_file,
        std::string_view role_prefix,
        std::stop_token st,
        std::string& err_out);
    void push_rx_blocking(std::span<const uint8_t> data, std::stop_token st);

    struct SftpTask {
        enum class Op : uint8_t {
            ListDir,
            SetJumpTarget,
            Close,
            Download,
            DownloadDir,
            DownloadDirTar,
            Upload,
            Mkdir,
            Delete,
            Rename,
        };
        Op op = Op::ListDir;
        std::string path1;
        std::string path2;
        std::wstring local_wpath;
        bool is_dir = false;
    };

    void emit_sftp(SftpEvent ev);
    void enqueue_sftp(SftpTask task);

    SshProfile profile_{};
    SshCallbacks callbacks_{};

    std::atomic<SessionState> state_{SessionState::Idle};
    SpscByteRing<262144> rx_ring_;

    std::mutex tx_mutex_;
    std::vector<uint8_t> tx_queue_;
    bool resize_pending_ = false;
    int pending_cols_ = 120;
    int pending_rows_ = 34;

    std::mutex sftp_mutex_;
    std::deque<SftpTask> sftp_queue_;
    std::atomic<bool> sftp_cancel_{false};

    std::jthread worker_;
};

} // namespace zt
