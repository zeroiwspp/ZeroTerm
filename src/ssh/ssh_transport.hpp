#pragma once

#include "core/secure_string.hpp"
#include "core/version.hpp"
#include "crypto/chacha20_poly1305.hpp"
#include "crypto/cng.hpp"
#include "crypto/openssh_key.hpp"

#include <array>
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

enum class CipherAlgo : uint8_t {
    None,
    ChaCha20Poly1305,
    Aes256Gcm,
    Aes256Ctr,
};

enum class MacAlgo : uint8_t {
    None,
    HmacSha256Etm,
    HmacSha256,
    HmacSha512,
};

struct KbdIntPrompt {
    std::string prompt;
    bool echo = false;
};

// Native zero-dependency SSH-2 transport, auth, and interactive session channel client.
// Supports:
//   - KEX: curve25519-sha256 (+ strict KEX CVE-2023-48795 Terrapin mitigation)
//   - Host keys: ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512, rsa-sha2-256
//   - Ciphers: chacha20-poly1305@openssh.com, aes256-gcm@openssh.com, aes256-ctr
//   - Auth: publickey (Windows ssh-agent + native OpenSSH Ed25519 keys), password, keyboard-interactive
class SshTransport {
public:
    SshTransport() = default;
    ~SshTransport();

    SshTransport(const SshTransport&) = delete;
    SshTransport& operator=(const SshTransport&) = delete;

    // 1. Connect TCP socket + perform SSH banner exchange & initial Curve25519 KEX.
    [[nodiscard]] bool connect_and_handshake(
        std::string_view host,
        uint16_t port,
        int timeout_sec,
        std::stop_token st,
        std::string& err_out);

    // 1b. Connect through an already-authenticated jump/bastion SshTransport via RFC 4254 "direct-tcpip".
    // Performs full end-to-end SSH banner exchange & Curve25519 KEX directly with the target host.
    [[nodiscard]] bool connect_and_handshake_via_jump(
        SshTransport& jump_transport,
        std::string_view host,
        uint16_t port,
        int timeout_sec,
        std::stop_token st,
        std::string& err_out);

    void close() noexcept;
    [[nodiscard]] bool is_connected() const noexcept {
        return sock_ != kInvalidSock || (jump_transport_ != nullptr && jump_transport_->tunnel_open());
    }

    // Server host key details available immediately after connect_and_handshake().
    [[nodiscard]] const std::string& server_host_key_type() const noexcept { return server_host_key_type_; }
    [[nodiscard]] const std::vector<uint8_t>& server_host_key_blob() const noexcept { return server_host_key_blob_; }

    // 2. Request "ssh-userauth" service.
    [[nodiscard]] bool request_userauth(std::stop_token st, std::string& err_out);

    // 3. Authentication methods (returns true on SSH_MSG_USERAUTH_SUCCESS).
    // Populates allowed_methods_out (comma-separated list from server) on failure.
    [[nodiscard]] bool auth_none(
        std::string_view username,
        std::string& allowed_methods_out,
        std::stop_token st,
        std::string& err_out);

    [[nodiscard]] bool auth_password(
        std::string_view username,
        const SecureString& password,
        std::stop_token st,
        std::string& err_out);

    [[nodiscard]] bool auth_keyboard_interactive(
        std::string_view username,
        const std::function<std::optional<std::vector<SecureString>>(
            std::string_view name,
            std::string_view instruction,
            const std::vector<KbdIntPrompt>& prompts)>& responder,
        std::stop_token st,
        std::string& err_out);

    [[nodiscard]] bool auth_publickey(
        std::string_view username,
        const crypto::SshPrivateKey& key,
        std::stop_token st,
        std::string& err_out);

    [[nodiscard]] bool auth_publickey_agent(
        std::string_view username,
        crypto::WindowsSshAgent& agent,
        const crypto::AgentIdentity& identity,
        std::stop_token st,
        std::string& err_out);

    // 4. Open interactive session channel + PTY + optional agent forwarding + shell.
    using AgentForwardHandler = std::function<void(std::span<const uint8_t> req, std::vector<uint8_t>& resp)>;

    void set_agent_forward_handler(AgentForwardHandler handler) {
        agent_forward_handler_ = std::move(handler);
    }
    void set_agent_forwarding_enabled(bool enabled) noexcept {
        agent_forwarding_enabled_ = enabled;
    }

    [[nodiscard]] bool open_shell(
        std::string_view term_type,
        int cols,
        int rows,
        std::stop_token st,
        std::string& err_out,
        bool request_agent_forwarding = false);

    [[nodiscard]] bool agent_forwarding_active() const noexcept { return agent_forwarding_enabled_; }

    // 5. Active session operations (shell channel).
    [[nodiscard]] bool send_channel_data(std::span<const uint8_t> data, std::stop_token st, std::string& err_out);
    [[nodiscard]] bool send_window_change(int cols, int rows, std::stop_token st, std::string& err_out);
    [[nodiscard]] bool send_keepalive(std::stop_token st, std::string& err_out);
    void send_disconnect_graceful() noexcept;

    // 6. Multiplexed RFC 4254 SFTP subsystem channel over the same authenticated transport.
    // If jump_exec_cmd is non-empty, opens a session channel with agent forwarding + "exec" (e.g. ssh -s hostB sftp).
    [[nodiscard]] bool open_sftp_channel(
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::stop_token st,
        std::string& err_out,
        std::string_view jump_exec_cmd = {},
        bool request_agent_forward = true);
    void close_sftp_channel() noexcept;
    [[nodiscard]] bool sftp_open() const noexcept { return sftp_ch_.open && !sftp_ch_.closed && !sftp_ch_.eof; }
    [[nodiscard]] const std::string& sftp_last_stderr() const noexcept { return sftp_stderr_; }
    [[nodiscard]] bool send_sftp_data(
        std::span<const uint8_t> data,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        const std::function<void(std::span<const uint8_t>)>& on_sftp_data,
        std::stop_token st,
        std::string& err_out);

    // 7. RFC 4254 "direct-tcpip" tunnel channel (used when acting as a ProxyJump bastion for an inner SshTransport).
    [[nodiscard]] bool open_direct_tcpip_channel(
        std::string_view dest_host,
        uint16_t dest_port,
        std::stop_token st,
        std::string& err_out);
    void close_direct_tcpip_channel() noexcept;
    [[nodiscard]] bool tunnel_open() const noexcept { return tunnel_ch_.open && !tunnel_ch_.closed && !tunnel_ch_.eof; }
    [[nodiscard]] bool tunnel_send(std::span<const uint8_t> data, std::stop_token st, std::string& err_out);
    [[nodiscard]] bool tunnel_recv_exact(std::span<uint8_t> out, int timeout_ms, std::stop_token st, std::string& err_out);
    [[nodiscard]] int tunnel_wait_readable(int timeout_ms, std::stop_token st);

    // Poll socket for up to timeout_ms and dispatch incoming shell + SFTP channel packets.
    // Returns false when shell channel closes or transport errors.
    [[nodiscard]] bool poll_channel(
        int timeout_ms,
        const std::function<void(std::span<const uint8_t>)>& on_shell_data,
        std::stop_token st,
        std::string& err_out,
        const std::function<void(std::span<const uint8_t>)>& on_sftp_data = {});

    [[nodiscard]] bool channel_eof() const noexcept { return shell_ch_.eof; }
    [[nodiscard]] bool channel_closed() const noexcept { return shell_ch_.closed; }

private:
    static constexpr uintptr_t kInvalidSock = ~uintptr_t{0};
    static constexpr uint32_t kInitialLocalWindow = 2 * 1024 * 1024;
    static constexpr uint32_t kMaxLocalPacket = 32768;
    static constexpr uint32_t kMaxWirePacket = 262144;
    static constexpr size_t kMaxAgentChannels = 128;
    static constexpr size_t kMaxAgentFrameLen = 262144;
    static constexpr size_t kMaxDeferredPackets = 4096;
    static constexpr size_t kMaxDeferredBytes = 64u * 1024u * 1024u;
    static constexpr uint64_t kRekeyByteLimit = 1ULL * 1024 * 1024 * 1024; // 1 GiB
    static constexpr uint64_t kRekeyPacketLimit = (1ULL << 28);            // ~268M packets
    static constexpr uint64_t kHardPacketLimit = (1ULL << 31);             // hard nonce-wrap ceiling

    bool maybe_rekey(std::stop_token st, std::string& err_out);

    struct CryptoDir {
        CipherAlgo cipher = CipherAlgo::None;
        MacAlgo mac = MacAlgo::None;
        crypto::OpenSshChaCha20Poly1305 chacha;
        crypto::Aes256Gcm aes_gcm;
        crypto::Aes256Ctr aes_ctr;
        std::array<uint8_t, 12> gcm_iv{};
        std::array<uint8_t, 64> mac_key{};
        size_t mac_key_len = 0;

        void reset() noexcept;
        void increment_gcm_iv() noexcept;
    };

    bool handshake_after_connect(int timeout_sec, std::stop_token st, std::string& err_out);
    bool pump_tunnel_packet(int timeout_ms, std::stop_token st, std::string& err_out);

    bool send_raw_all(std::span<const uint8_t> bytes, std::stop_token st, std::string& err_out);
    bool recv_raw_exact(std::span<uint8_t> out, int timeout_ms, std::stop_token st, std::string& err_out);
    int wait_readable(int timeout_ms, std::stop_token st);

    bool send_packet(std::span<const uint8_t> payload, std::stop_token st, std::string& err_out);
    bool recv_packet(std::vector<uint8_t>& payload_out, int timeout_ms, std::stop_token st, std::string& err_out);

    enum class RecvPacketResult : uint8_t {
        Packet,
        HandledTransport,
        Error,
    };

    // Read a single packet (or pop one buffered before a mid-session rekey) and handle
    // transport-level messages (IGNORE / DEBUG / PING / GLOBAL_REQUEST / KEXINIT) without
    // blocking for a subsequent packet when the socket goes idle.
    RecvPacketResult recv_one_packet_filtered(
        std::vector<uint8_t>& payload_out,
        int timeout_ms,
        std::stop_token st,
        std::string& err_out);

    // Read next non-transport packet while transparently handling IGNORE / DEBUG / GLOBAL_REQUEST / rekeying.
    bool recv_packet_filtered(std::vector<uint8_t>& payload_out, int timeout_ms, std::stop_token st, std::string& err_out);

    bool perform_kex(
        std::optional<std::vector<uint8_t>> server_kexinit_already_read,
        std::stop_token st,
        std::string& err_out);

    bool derive_and_install_keys(
        std::span<const uint8_t, 32> shared_k,
        std::span<const uint8_t, 32> exchange_h,
        CipherAlgo c2s_cipher,
        CipherAlgo s2c_cipher,
        MacAlgo c2s_mac,
        MacAlgo s2c_mac,
        bool install_tx,
        bool install_rx);

    static bool verify_host_signature(
        std::string_view host_key_alg,
        std::span<const uint8_t> host_key_blob,
        std::span<const uint8_t> exchange_h,
        std::span<const uint8_t> sig_blob);

    struct ChannelState {
        uint32_t local_id = 0;
        uint32_t remote_id = 0;
        uint32_t remote_window = 0;
        uint32_t remote_max_packet = 32768;
        uint32_t local_window = kInitialLocalWindow;
        bool open = false;
        bool eof = false;
        bool closed = false;
        std::vector<uint8_t> queued_tx;

        void reset(uint32_t lid) noexcept {
            local_id = lid;
            remote_id = 0;
            remote_window = 0;
            remote_max_packet = 32768;
            local_window = kInitialLocalWindow;
            open = false;
            eof = false;
            closed = false;
            queued_tx.clear();
        }
    };

    struct AgentChannel {
        ChannelState ch{};
        std::vector<uint8_t> rx_buf;
    };

    uint32_t allocate_local_channel_id() noexcept;
    bool send_data_on_channel(ChannelState& ch, std::span<const uint8_t> data, std::stop_token st, std::string& err_out);
    bool handle_agent_channel_data(AgentChannel& ac, std::span<const uint8_t> data, std::stop_token st, std::string& err_out);

    bool handle_channel_packet(
        std::span<const uint8_t> pkt,
        const std::function<void(std::span<const uint8_t>)>* on_shell_data,
        const std::function<void(std::span<const uint8_t>)>* on_sftp_data,
        std::stop_token st,
        std::string& err_out);

    uintptr_t sock_ = kInvalidSock;
    SshTransport* jump_transport_ = nullptr;

    std::string client_banner_ = kSshClientBanner;
    std::string server_banner_;
    std::array<uint8_t, 32> session_id_{};
    bool has_session_id_ = false;
    bool strict_kex_ = false;
    bool initial_kex_done_ = false;

    std::string server_host_key_type_;
    std::vector<uint8_t> server_host_key_blob_;

    uint32_t tx_seq_ = 0;
    uint32_t rx_seq_ = 0;
    uint64_t bytes_since_kex_ = 0;
    uint64_t pkts_since_kex_ = 0;
    bool in_kex_ = false;
    CryptoDir tx_crypto_{};
    CryptoDir rx_crypto_{};

    // Pending keys staged between KEX_ECDH_REPLY and NEWKEYS
    bool have_pending_keys_ = false;
    std::array<uint8_t, 32> pending_k_{};
    std::array<uint8_t, 32> pending_h_{};
    CipherAlgo pending_c2s_cipher_ = CipherAlgo::None;
    CipherAlgo pending_s2c_cipher_ = CipherAlgo::None;
    MacAlgo pending_c2s_mac_ = MacAlgo::None;
    MacAlgo pending_s2c_mac_ = MacAlgo::None;

    // Multiplexed channels (0 = interactive shell, >=1 = SFTP, direct-tcpip tunnel, & forwarded auth-agent channels)
    ChannelState shell_ch_{};
    ChannelState sftp_ch_{};
    ChannelState tunnel_ch_{};
    std::vector<uint8_t> tunnel_rx_;
    size_t tunnel_rx_off_ = 0;
    std::string sftp_stderr_;
    std::deque<std::vector<uint8_t>> deferred_rx_packets_;
    size_t deferred_rx_bytes_ = 0;
    std::vector<AgentChannel> agent_channels_;
    uint32_t next_extra_local_id_ = 1;
    bool agent_forwarding_enabled_ = false;
    AgentForwardHandler agent_forward_handler_;
};

} // namespace zt::ssh
