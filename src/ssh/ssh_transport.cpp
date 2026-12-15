#include "ssh/ssh_transport.hpp"
#include "ssh/ssh_wire.hpp"
#include "crypto/curve25519.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <chrono>
#include <cstring>

namespace zt::ssh {

namespace {

std::vector<std::string_view> split_csv(std::string_view csv) {
    std::vector<std::string_view> out;
    size_t start = 0;
    while (start < csv.size()) {
        size_t comma = csv.find(',', start);
        if (comma == std::string_view::npos) comma = csv.size();
        if (comma > start) out.push_back(csv.substr(start, comma - start));
        start = comma + 1;
    }
    return out;
}

bool csv_contains(std::string_view csv, std::string_view needle) {
    for (auto item : split_csv(csv)) {
        if (item == needle) return true;
    }
    return false;
}

std::string_view negotiate_first(std::string_view client_list, std::string_view server_list) {
    for (auto c : split_csv(client_list)) {
        if (csv_contains(server_list, c)) return c;
    }
    return {};
}

CipherAlgo cipher_from_name(std::string_view name) noexcept {
    if (name == "chacha20-poly1305@openssh.com") return CipherAlgo::ChaCha20Poly1305;
    if (name == "aes256-gcm@openssh.com") return CipherAlgo::Aes256Gcm;
    if (name == "aes256-ctr") return CipherAlgo::Aes256Ctr;
    return CipherAlgo::None;
}

MacAlgo mac_from_name(std::string_view name) noexcept {
    if (name == "hmac-sha2-256-etm@openssh.com") return MacAlgo::HmacSha256Etm;
    if (name == "hmac-sha2-256") return MacAlgo::HmacSha256;
    if (name == "hmac-sha2-512") return MacAlgo::HmacSha512;
    return MacAlgo::None;
}

bool cipher_is_aead(CipherAlgo c) noexcept {
    return c == CipherAlgo::ChaCha20Poly1305 || c == CipherAlgo::Aes256Gcm;
}

// RFC 4253 Section 7.2 key derivation using SHA-256 (for curve25519-sha256)
std::vector<uint8_t> derive_key_bytes(
    std::span<const uint8_t> k_mpint_encoded,
    std::span<const uint8_t, 32> exchange_h,
    char letter,
    std::span<const uint8_t, 32> session_id,
    size_t needed) {
    std::vector<uint8_t> out;
    out.reserve(((needed + 31) / 32) * 32);

    // K1 = HASH(K || H || X || session_id)
    {
        crypto::Sha256 h;
        h.update(k_mpint_encoded);
        h.update(exchange_h);
        const uint8_t x = static_cast<uint8_t>(letter);
        h.update(std::span<const uint8_t>(&x, 1));
        h.update(session_id);
        auto k1 = h.finalize();
        out.insert(out.end(), k1.begin(), k1.end());
    }

    while (out.size() < needed) {
        crypto::Sha256 h;
        h.update(k_mpint_encoded);
        h.update(exchange_h);
        h.update(out);
        auto kn = h.finalize();
        out.insert(out.end(), kn.begin(), kn.end());
    }
    out.resize(needed);
    return out;
}

// Convert SSH mpint to fixed 32-byte big-endian unsigned integer (for ECDSA P-256 r, s)
bool mpint_to_fixed32(std::span<const uint8_t> mpint, std::array<uint8_t, 32>& out) noexcept {
    while (!mpint.empty() && mpint.front() == 0) mpint = mpint.subspan(1);
    if (mpint.size() > 32) return false;
    out.fill(0);
    std::memcpy(out.data() + (32 - mpint.size()), mpint.data(), mpint.size());
    return true;
}

} // namespace

void SshTransport::CryptoDir::reset() noexcept {
    cipher = CipherAlgo::None;
    mac = MacAlgo::None;
    chacha.reset();
    aes_gcm.reset();
    aes_ctr.reset();
    crypto::secure_wipe(gcm_iv.data(), gcm_iv.size());
    crypto::secure_wipe(mac_key.data(), mac_key.size());
    mac_key_len = 0;
}

void SshTransport::CryptoDir::increment_gcm_iv() noexcept {
    // OpenSSH / RFC 5647: increment 64-bit big-endian invocation counter in bytes [4..11]
    for (int i = 11; i >= 4; --i) {
        if (++gcm_iv[static_cast<size_t>(i)] != 0) break;
    }
}

SshTransport::~SshTransport() {
    close();
}

void SshTransport::close() noexcept {
    if (jump_transport_) {
        jump_transport_->close_direct_tcpip_channel();
        jump_transport_ = nullptr;
    }
    if (sock_ != kInvalidSock) {
        closesocket(static_cast<SOCKET>(sock_));
        sock_ = kInvalidSock;
    }
    tx_crypto_.reset();
    rx_crypto_.reset();
    crypto::secure_wipe(session_id_.data(), session_id_.size());
    crypto::secure_wipe(pending_k_.data(), pending_k_.size());
    crypto::secure_wipe(pending_h_.data(), pending_h_.size());
    has_session_id_ = false;
    strict_kex_ = false;
    initial_kex_done_ = false;
    have_pending_keys_ = false;
    tx_seq_ = 0;
    rx_seq_ = 0;
    bytes_since_kex_ = 0;
    pkts_since_kex_ = 0;
    in_kex_ = false;
    shell_ch_.reset(0);
    sftp_ch_.reset(1);
    tunnel_ch_.reset(2);
    tunnel_rx_.clear();
    tunnel_rx_off_ = 0;
    sftp_stderr_.clear();
    deferred_rx_packets_.clear();
    deferred_rx_bytes_ = 0;
    agent_channels_.clear();
    next_extra_local_id_ = 1;
    agent_forwarding_enabled_ = false;
}

uint32_t SshTransport::allocate_local_channel_id() noexcept {
    for (int tries = 0; tries < 64; ++tries) {
        uint32_t cand = next_extra_local_id_++;
        if (cand == 0) cand = next_extra_local_id_++;
        bool collision = (sftp_ch_.open && sftp_ch_.local_id == cand) ||
                         (tunnel_ch_.open && tunnel_ch_.local_id == cand);
        for (const auto& ac : agent_channels_) {
            if (ac.ch.local_id == cand) {
                collision = true;
                break;
            }
        }
        if (!collision) return cand;
    }
    uint32_t fallback = next_extra_local_id_++;
    return fallback == 0 ? next_extra_local_id_++ : fallback;
}

int SshTransport::wait_readable(int timeout_ms, std::stop_token st) {
    if (jump_transport_) {
        return jump_transport_->tunnel_wait_readable(timeout_ms, st);
    }
    if (sock_ == kInvalidSock) return -1;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(0, timeout_ms));

    while (!st.stop_requested()) {
        const auto now = std::chrono::steady_clock::now();
        int rem_ms = 0;
        if (timeout_ms > 0) {
            if (now >= deadline) return 0;
            rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            rem_ms = std::clamp(rem_ms, 1, 50);
        }

        WSAPOLLFD pfd{};
        pfd.fd = static_cast<SOCKET>(sock_);
        pfd.events = POLLRDNORM;
        const int rc = WSAPoll(&pfd, 1, rem_ms);
        if (rc > 0) {
            if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
            if (pfd.revents & (POLLRDNORM | POLLHUP)) return 1;
        } else if (rc < 0) {
            return -1;
        }
        if (timeout_ms == 0) return 0;
    }
    return -1;
}

bool SshTransport::send_raw_all(std::span<const uint8_t> bytes, std::stop_token st, std::string& err_out) {
    if (jump_transport_) {
        return jump_transport_->tunnel_send(bytes, st, err_out);
    }
    if (sock_ == kInvalidSock) {
        err_out = "Socket not connected.";
        return false;
    }
    size_t sent = 0;
    while (sent < bytes.size()) {
        if (st.stop_requested()) {
            err_out = "Cancelled.";
            return false;
        }
        const int n = ::send(
            static_cast<SOCKET>(sock_),
            reinterpret_cast<const char*>(bytes.data() + sent),
            static_cast<int>(std::min<size_t>(bytes.size() - sent, 65536)),
            0);
        if (n > 0) {
            sent += static_cast<size_t>(n);
        } else if (n == SOCKET_ERROR) {
            const int werr = WSAGetLastError();
            if (werr == WSAEWOULDBLOCK) {
                WSAPOLLFD pfd{};
                pfd.fd = static_cast<SOCKET>(sock_);
                pfd.events = POLLWRNORM;
                const int prc = WSAPoll(&pfd, 1, 50);
                if (prc < 0) {
                    err_out = "Socket poll error while sending.";
                    return false;
                }
                continue;
            }
            err_out = "Socket send error (" + std::to_string(werr) + ").";
            return false;
        } else {
            err_out = "Remote peer closed connection.";
            return false;
        }
    }
    return true;
}

bool SshTransport::recv_raw_exact(std::span<uint8_t> out, int timeout_ms, std::stop_token st, std::string& err_out) {
    if (jump_transport_) {
        return jump_transport_->tunnel_recv_exact(out, timeout_ms, st, err_out);
    }
    if (sock_ == kInvalidSock) {
        err_out = "Socket not connected.";
        return false;
    }
    size_t got = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));

    while (got < out.size()) {
        if (st.stop_requested()) {
            err_out = "Cancelled.";
            return false;
        }
        const int n = ::recv(
            static_cast<SOCKET>(sock_),
            reinterpret_cast<char*>(out.data() + got),
            static_cast<int>(out.size() - got),
            0);
        if (n > 0) {
            got += static_cast<size_t>(n);
        } else if (n == 0) {
            err_out = "Remote host closed connection.";
            return false;
        } else {
            const int werr = WSAGetLastError();
            if (werr == WSAEWOULDBLOCK) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) {
                    err_out = "Timed out waiting for server data.";
                    return false;
                }
                const int rem = static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
                if (wait_readable(rem, st) <= 0) {
                    err_out = st.stop_requested() ? "Cancelled." : "Timed out waiting for server data.";
                    return false;
                }
                continue;
            }
            err_out = "Socket recv error (" + std::to_string(werr) + ").";
            return false;
        }
    }
    return true;
}

bool SshTransport::send_packet(std::span<const uint8_t> payload, std::stop_token st, std::string& err_out) {
    if (payload.empty() || payload.size() > kMaxWirePacket) {
        err_out = "Invalid outgoing SSH packet size.";
        return false;
    }
    if (tx_crypto_.cipher != CipherAlgo::None && pkts_since_kex_ >= kHardPacketLimit) {
        err_out = "Session aborted: cipher packet limit exceeded without rekey (nonce-wrap protection).";
        return false;
    }

    const uint32_t seq = tx_seq_++;
    if (tx_crypto_.cipher != CipherAlgo::None) {
        ++pkts_since_kex_;
        bytes_since_kex_ += payload.size();
    }
    const bool etm_or_aead =
        tx_crypto_.cipher == CipherAlgo::ChaCha20Poly1305 ||
        tx_crypto_.cipher == CipherAlgo::Aes256Gcm ||
        (tx_crypto_.cipher == CipherAlgo::Aes256Ctr && tx_crypto_.mac == MacAlgo::HmacSha256Etm);

    size_t block_size = 8;
    if (tx_crypto_.cipher == CipherAlgo::Aes256Gcm || tx_crypto_.cipher == CipherAlgo::Aes256Ctr) {
        block_size = 16;
    }

    // RFC 4253 / OpenSSH padding rules:
    //   - For AEAD & ETM, packet_length is NOT part of the padded block; (1 + payload + pad) % block_size == 0.
    //   - For plain / standard CTR, (4 + 1 + payload + pad) % block_size == 0.
    const size_t unpadded = (etm_or_aead ? 1 : 5) + payload.size();
    size_t pad_len = block_size - (unpadded % block_size);
    if (pad_len < 4) pad_len += block_size;

    const uint32_t pkt_len = static_cast<uint32_t>(1 + payload.size() + pad_len);
    std::array<uint8_t, 4> len_be{
        static_cast<uint8_t>((pkt_len >> 24) & 0xFF),
        static_cast<uint8_t>((pkt_len >> 16) & 0xFF),
        static_cast<uint8_t>((pkt_len >> 8) & 0xFF),
        static_cast<uint8_t>(pkt_len & 0xFF),
    };

    std::vector<uint8_t> body(pkt_len);
    body[0] = static_cast<uint8_t>(pad_len);
    std::memcpy(body.data() + 1, payload.data(), payload.size());
    if (tx_crypto_.cipher != CipherAlgo::None) {
        (void)crypto::random_bytes(std::span<uint8_t>(body.data() + 1 + payload.size(), pad_len));
    } else {
        std::memset(body.data() + 1 + payload.size(), 0, pad_len);
    }

    std::vector<uint8_t> wire;
    if (tx_crypto_.cipher == CipherAlgo::None) {
        wire.resize(4 + body.size());
        std::memcpy(wire.data(), len_be.data(), 4);
        std::memcpy(wire.data() + 4, body.data(), body.size());
    } else if (tx_crypto_.cipher == CipherAlgo::ChaCha20Poly1305) {
        wire.resize(4 + body.size() + 16);
        tx_crypto_.chacha.encrypt_packet(
            seq,
            len_be,
            body,
            std::span<uint8_t, 4>(wire.data(), 4),
            std::span<uint8_t>(wire.data() + 4, body.size()),
            std::span<uint8_t, 16>(wire.data() + 4 + body.size(), 16));
    } else if (tx_crypto_.cipher == CipherAlgo::Aes256Gcm) {
        wire.resize(4 + body.size() + 16);
        std::memcpy(wire.data(), len_be.data(), 4);
        const bool ok = tx_crypto_.aes_gcm.encrypt(
            tx_crypto_.gcm_iv,
            len_be,
            body,
            std::span<uint8_t>(wire.data() + 4, body.size()),
            std::span<uint8_t, 16>(wire.data() + 4 + body.size(), 16));
        tx_crypto_.increment_gcm_iv();
        if (!ok) {
            err_out = "AES-256-GCM encryption failed.";
            return false;
        }
    } else if (tx_crypto_.cipher == CipherAlgo::Aes256Ctr) {
        std::array<uint8_t, 4> seq_be{
            static_cast<uint8_t>((seq >> 24) & 0xFF),
            static_cast<uint8_t>((seq >> 16) & 0xFF),
            static_cast<uint8_t>((seq >> 8) & 0xFF),
            static_cast<uint8_t>(seq & 0xFF),
        };
        if (tx_crypto_.mac == MacAlgo::HmacSha256Etm) {
            wire.resize(4 + body.size() + 32);
            std::memcpy(wire.data(), len_be.data(), 4);
            if (!tx_crypto_.aes_ctr.process(body, std::span<uint8_t>(wire.data() + 4, body.size()))) {
                err_out = "AES-256-CTR encryption failed.";
                return false;
            }
            std::vector<uint8_t> mac_in(4 + 4 + body.size());
            std::memcpy(mac_in.data(), seq_be.data(), 4);
            std::memcpy(mac_in.data() + 4, wire.data(), 4 + body.size());
            auto tag = crypto::hmac_sha256(
                std::span<const uint8_t>(tx_crypto_.mac_key.data(), tx_crypto_.mac_key_len), mac_in);
            std::memcpy(wire.data() + 4 + body.size(), tag.data(), 32);
        } else {
            const size_t mac_len = (tx_crypto_.mac == MacAlgo::HmacSha512) ? 64 : 32;
            std::vector<uint8_t> plain_all(4 + body.size());
            std::memcpy(plain_all.data(), len_be.data(), 4);
            std::memcpy(plain_all.data() + 4, body.data(), body.size());

            std::vector<uint8_t> mac_in(4 + plain_all.size());
            std::memcpy(mac_in.data(), seq_be.data(), 4);
            std::memcpy(mac_in.data() + 4, plain_all.data(), plain_all.size());

            wire.resize(plain_all.size() + mac_len);
            if (!tx_crypto_.aes_ctr.process(plain_all, std::span<uint8_t>(wire.data(), plain_all.size()))) {
                err_out = "AES-256-CTR encryption failed.";
                return false;
            }
            if (tx_crypto_.mac == MacAlgo::HmacSha512) {
                auto tag = crypto::hmac_sha512(
                    std::span<const uint8_t>(tx_crypto_.mac_key.data(), tx_crypto_.mac_key_len), mac_in);
                std::memcpy(wire.data() + plain_all.size(), tag.data(), 64);
            } else {
                auto tag = crypto::hmac_sha256(
                    std::span<const uint8_t>(tx_crypto_.mac_key.data(), tx_crypto_.mac_key_len), mac_in);
                std::memcpy(wire.data() + plain_all.size(), tag.data(), 32);
            }
            crypto::secure_wipe(plain_all.data(), plain_all.size());
            crypto::secure_wipe(mac_in.data(), mac_in.size());
        }
    }

    crypto::secure_wipe(body.data(), body.size());
    return send_raw_all(wire, st, err_out);
}

bool SshTransport::recv_packet(
    std::vector<uint8_t>& payload_out,
    int timeout_ms,
    std::stop_token st,
    std::string& err_out) {
    if (rx_crypto_.cipher != CipherAlgo::None && pkts_since_kex_ >= kHardPacketLimit) {
        err_out = "Session aborted: incoming cipher packet limit exceeded without rekey.";
        return false;
    }
    const uint32_t seq = rx_seq_++;
    std::array<uint8_t, 4> raw_len{};
    if (!recv_raw_exact(raw_len, timeout_ms, st, err_out)) {
        return false;
    }

    std::array<uint8_t, 4> plain_len_be = raw_len;
    if (rx_crypto_.cipher == CipherAlgo::ChaCha20Poly1305) {
        rx_crypto_.chacha.crypt_length(seq, raw_len, plain_len_be);
    } else if (rx_crypto_.cipher == CipherAlgo::Aes256Ctr && rx_crypto_.mac != MacAlgo::HmacSha256Etm) {
        if (!rx_crypto_.aes_ctr.process(raw_len, plain_len_be)) {
            err_out = "AES-256-CTR length decrypt failed.";
            return false;
        }
    }

    const uint32_t pkt_len = (static_cast<uint32_t>(plain_len_be[0]) << 24) |
                             (static_cast<uint32_t>(plain_len_be[1]) << 16) |
                             (static_cast<uint32_t>(plain_len_be[2]) << 8) |
                             static_cast<uint32_t>(plain_len_be[3]);
    if (pkt_len < 2 || pkt_len > kMaxWirePacket) {
        err_out = "Invalid incoming SSH packet length: " + std::to_string(pkt_len);
        return false;
    }

    std::vector<uint8_t> body(pkt_len);
    if (rx_crypto_.cipher == CipherAlgo::None) {
        if (!recv_raw_exact(body, timeout_ms, st, err_out)) return false;
    } else if (rx_crypto_.cipher == CipherAlgo::ChaCha20Poly1305) {
        std::vector<uint8_t> enc_and_tag(pkt_len + 16);
        if (!recv_raw_exact(enc_and_tag, timeout_ms, st, err_out)) return false;
        if (!rx_crypto_.chacha.decrypt_packet(
                seq,
                raw_len,
                std::span<const uint8_t>(enc_and_tag.data(), pkt_len),
                std::span<const uint8_t, 16>(enc_and_tag.data() + pkt_len, 16),
                body)) {
            err_out = "ChaCha20-Poly1305 MAC verification failed (corrupted or tampered packet).";
            return false;
        }
    } else if (rx_crypto_.cipher == CipherAlgo::Aes256Gcm) {
        std::vector<uint8_t> enc_and_tag(pkt_len + 16);
        if (!recv_raw_exact(enc_and_tag, timeout_ms, st, err_out)) return false;
        const bool ok = rx_crypto_.aes_gcm.decrypt(
            rx_crypto_.gcm_iv,
            raw_len,
            std::span<const uint8_t>(enc_and_tag.data(), pkt_len),
            std::span<const uint8_t, 16>(enc_and_tag.data() + pkt_len, 16),
            body);
        rx_crypto_.increment_gcm_iv();
        if (!ok) {
            err_out = "AES-256-GCM tag verification failed.";
            return false;
        }
    } else if (rx_crypto_.cipher == CipherAlgo::Aes256Ctr) {
        const size_t mac_len = (rx_crypto_.mac == MacAlgo::HmacSha512) ? 64 : 32;
        std::vector<uint8_t> enc_and_mac(pkt_len + mac_len);
        if (!recv_raw_exact(enc_and_mac, timeout_ms, st, err_out)) return false;

        std::array<uint8_t, 4> seq_be{
            static_cast<uint8_t>((seq >> 24) & 0xFF),
            static_cast<uint8_t>((seq >> 16) & 0xFF),
            static_cast<uint8_t>((seq >> 8) & 0xFF),
            static_cast<uint8_t>(seq & 0xFF),
        };
        const auto wire_tag = std::span<const uint8_t>(enc_and_mac.data() + pkt_len, mac_len);

        if (rx_crypto_.mac == MacAlgo::HmacSha256Etm) {
            std::vector<uint8_t> mac_in(4 + 4 + pkt_len);
            std::memcpy(mac_in.data(), seq_be.data(), 4);
            std::memcpy(mac_in.data() + 4, raw_len.data(), 4);
            std::memcpy(mac_in.data() + 8, enc_and_mac.data(), pkt_len);
            auto expected = crypto::hmac_sha256(
                std::span<const uint8_t>(rx_crypto_.mac_key.data(), rx_crypto_.mac_key_len), mac_in);
            if (!crypto::constant_time_equal(expected, wire_tag)) {
                err_out = "HMAC-SHA256-ETM verification failed.";
                return false;
            }
            if (!rx_crypto_.aes_ctr.process(std::span<const uint8_t>(enc_and_mac.data(), pkt_len), body)) {
                err_out = "AES-256-CTR decrypt failed.";
                return false;
            }
        } else {
            if (!rx_crypto_.aes_ctr.process(std::span<const uint8_t>(enc_and_mac.data(), pkt_len), body)) {
                err_out = "AES-256-CTR decrypt failed.";
                return false;
            }
            std::vector<uint8_t> mac_in(4 + 4 + pkt_len);
            std::memcpy(mac_in.data(), seq_be.data(), 4);
            std::memcpy(mac_in.data() + 4, plain_len_be.data(), 4);
            std::memcpy(mac_in.data() + 8, body.data(), pkt_len);
            bool mac_ok = false;
            if (rx_crypto_.mac == MacAlgo::HmacSha512) {
                auto expected = crypto::hmac_sha512(
                    std::span<const uint8_t>(rx_crypto_.mac_key.data(), rx_crypto_.mac_key_len), mac_in);
                mac_ok = crypto::constant_time_equal(expected, wire_tag);
            } else {
                auto expected = crypto::hmac_sha256(
                    std::span<const uint8_t>(rx_crypto_.mac_key.data(), rx_crypto_.mac_key_len), mac_in);
                mac_ok = crypto::constant_time_equal(expected, wire_tag);
            }
            crypto::secure_wipe(mac_in.data(), mac_in.size());
            if (!mac_ok) {
                err_out = "HMAC verification failed.";
                return false;
            }
        }
    }

    const uint8_t pad_len = body[0];
    if (static_cast<size_t>(pad_len) + 1 > body.size()) {
        err_out = "Malformed SSH packet padding.";
        return false;
    }
    const size_t payload_len = body.size() - 1 - pad_len;
    payload_out.assign(body.begin() + 1, body.begin() + 1 + static_cast<ptrdiff_t>(payload_len));
    crypto::secure_wipe(body.data(), body.size());
    if (rx_crypto_.cipher != CipherAlgo::None) {
        ++pkts_since_kex_;
        bytes_since_kex_ += payload_len;
    }
    return !payload_out.empty();
}

bool SshTransport::maybe_rekey(std::stop_token st, std::string& err_out) {
    if (!initial_kex_done_ || in_kex_) return true;
    if (bytes_since_kex_ < kRekeyByteLimit && pkts_since_kex_ < kRekeyPacketLimit) return true;
    return perform_kex(std::nullopt, st, err_out);
}

SshTransport::RecvPacketResult SshTransport::recv_one_packet_filtered(
    std::vector<uint8_t>& payload_out,
    int timeout_ms,
    std::stop_token st,
    std::string& err_out) {
    if (!deferred_rx_packets_.empty()) {
        payload_out = std::move(deferred_rx_packets_.front());
        deferred_rx_packets_.pop_front();
        deferred_rx_bytes_ = (payload_out.size() <= deferred_rx_bytes_)
                                 ? (deferred_rx_bytes_ - payload_out.size())
                                 : 0;
    } else {
        if (!recv_packet(payload_out, timeout_ms, st, err_out)) {
            return RecvPacketResult::Error;
        }
    }
    if (payload_out.empty()) {
        return RecvPacketResult::HandledTransport;
    }
    const uint8_t msg = payload_out[0];

    if (msg == Msg::Disconnect) {
        WireReader rd(std::span<const uint8_t>(payload_out).subspan(1));
        uint32_t reason = 0;
        std::string desc;
        (void)rd.read_u32(reason);
        (void)rd.read_string(desc);
        err_out = "Server disconnected (" + std::to_string(reason) + "): " + desc;
        return RecvPacketResult::Error;
    }
    if (msg == Msg::Ignore || msg == Msg::Debug || msg == Msg::ExtInfo ||
        msg == Msg::UserauthBanner || msg == Msg::Unimplemented) {
        if (strict_kex_ && !initial_kex_done_) {
            err_out = "Strict KEX violation: unexpected message before NEWKEYS.";
            return RecvPacketResult::Error;
        }
        return RecvPacketResult::HandledTransport;
    }
    if (msg == Msg::Ping) {
        WireReader rd(std::span<const uint8_t>(payload_out).subspan(1));
        std::span<const uint8_t> data;
        if (rd.read_bytes(data)) {
            WireWriter pong(data.size() + 8);
            pong.write_byte(Msg::Pong);
            pong.write_bytes(data);
            (void)send_packet(pong.span(), st, err_out);
        }
        return RecvPacketResult::HandledTransport;
    }
    if (msg == Msg::GlobalRequest) {
        WireReader rd(std::span<const uint8_t>(payload_out).subspan(1));
        std::string req_name;
        bool want_reply = false;
        if (rd.read_string(req_name) && rd.read_bool(want_reply) && want_reply) {
            const uint8_t reply[1] = {Msg::RequestFailure};
            (void)send_packet(reply, st, err_out);
        }
        return RecvPacketResult::HandledTransport;
    }
    if (msg == Msg::KexInit && initial_kex_done_) {
        // Server-initiated rekeying
        if (!perform_kex(std::move(payload_out), st, err_out)) {
            return RecvPacketResult::Error;
        }
        return RecvPacketResult::HandledTransport;
    }
    return RecvPacketResult::Packet;
}

bool SshTransport::recv_packet_filtered(
    std::vector<uint8_t>& payload_out,
    int timeout_ms,
    std::stop_token st,
    std::string& err_out) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));
    while (true) {
        const auto now = std::chrono::steady_clock::now();
        int rem_ms = 1;
        if (now < deadline) {
            rem_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem_ms < 1) rem_ms = 1;
        } else if (deferred_rx_packets_.empty()) {
            err_out = "Timed out waiting for server data.";
            return false;
        }
        const auto res = recv_one_packet_filtered(payload_out, rem_ms, st, err_out);
        if (res == RecvPacketResult::Packet) return true;
        if (res == RecvPacketResult::Error) return false;
    }
}

bool SshTransport::verify_host_signature(
    std::string_view host_key_alg,
    std::span<const uint8_t> host_key_blob,
    std::span<const uint8_t> exchange_h,
    std::span<const uint8_t> sig_blob) {
    WireReader kr(host_key_blob);
    WireReader sr(sig_blob);
    std::string key_type, sig_alg;
    if (!kr.read_string(key_type) || !sr.read_string(sig_alg)) return false;

    if (host_key_alg == "ssh-ed25519") {
        std::span<const uint8_t> pub, sig;
        if (key_type != "ssh-ed25519" || sig_alg != "ssh-ed25519") return false;
        if (!kr.read_bytes(pub) || pub.size() != 32) return false;
        if (!sr.read_bytes(sig) || sig.size() != 64) return false;
        return crypto::ed25519_verify(
            std::span<const uint8_t, 64>(sig.data(), 64),
            exchange_h,
            std::span<const uint8_t, 32>(pub.data(), 32));
    }

    if (host_key_alg == "ecdsa-sha2-nistp256") {
        std::string curve;
        std::span<const uint8_t> q_point, sig_inner;
        if (key_type != "ecdsa-sha2-nistp256" || sig_alg != "ecdsa-sha2-nistp256") return false;
        if (!kr.read_string(curve) || curve != "nistp256") return false;
        if (!kr.read_bytes(q_point) || q_point.size() != 65 || q_point[0] != 0x04) return false;
        if (!sr.read_bytes(sig_inner)) return false;

        WireReader rs_rd(sig_inner);
        std::span<const uint8_t> r_mp, s_mp;
        std::array<uint8_t, 32> r32{}, s32{};
        if (!rs_rd.read_bytes(r_mp) || !rs_rd.read_bytes(s_mp)) return false;
        if (!mpint_to_fixed32(r_mp, r32) || !mpint_to_fixed32(s_mp, s32)) return false;

        return crypto::ecdsa_p256_verify(
            std::span<const uint8_t, 32>(q_point.data() + 1, 32),
            std::span<const uint8_t, 32>(q_point.data() + 33, 32),
            exchange_h, r32, s32);
    }

    if (host_key_alg == "rsa-sha2-512" || host_key_alg == "rsa-sha2-256") {
        std::span<const uint8_t> e_mp, n_mp, sig;
        if (key_type != "ssh-rsa" || sig_alg != host_key_alg) return false;
        if (!kr.read_bytes(e_mp) || !kr.read_bytes(n_mp)) return false;
        if (!sr.read_bytes(sig)) return false;
        return crypto::rsa_verify_pkcs1(n_mp, e_mp, exchange_h, sig, host_key_alg == "rsa-sha2-512");
    }

    return false;
}

bool SshTransport::derive_and_install_keys(
    std::span<const uint8_t, 32> shared_k,
    std::span<const uint8_t, 32> exchange_h,
    CipherAlgo c2s_cipher,
    CipherAlgo s2c_cipher,
    MacAlgo c2s_mac,
    MacAlgo s2c_mac,
    bool install_tx,
    bool install_rx) {
    WireWriter k_enc(40);
    k_enc.write_mpint_unsigned(shared_k);

    auto install_one = [&](CryptoDir& dir, CipherAlgo cipher, MacAlgo mac, char iv_l, char key_l, char mac_l) -> bool {
        dir.reset();
        dir.cipher = cipher;
        dir.mac = mac;

        if (cipher == CipherAlgo::ChaCha20Poly1305) {
            auto key = derive_key_bytes(k_enc.span(), exchange_h, key_l, session_id_, 64);
            dir.chacha.init(std::span<const uint8_t, 64>(key.data(), 64));
            crypto::secure_wipe(key.data(), key.size());
            return true;
        }
        if (cipher == CipherAlgo::Aes256Gcm) {
            auto iv = derive_key_bytes(k_enc.span(), exchange_h, iv_l, session_id_, 12);
            auto key = derive_key_bytes(k_enc.span(), exchange_h, key_l, session_id_, 32);
            std::memcpy(dir.gcm_iv.data(), iv.data(), 12);
            const bool ok = dir.aes_gcm.init(std::span<const uint8_t, 32>(key.data(), 32));
            crypto::secure_wipe(iv.data(), iv.size());
            crypto::secure_wipe(key.data(), key.size());
            return ok;
        }
        if (cipher == CipherAlgo::Aes256Ctr) {
            auto iv = derive_key_bytes(k_enc.span(), exchange_h, iv_l, session_id_, 16);
            auto key = derive_key_bytes(k_enc.span(), exchange_h, key_l, session_id_, 32);
            const size_t mlen = (mac == MacAlgo::HmacSha512) ? 64 : 32;
            auto mk = derive_key_bytes(k_enc.span(), exchange_h, mac_l, session_id_, mlen);
            const bool ok = dir.aes_ctr.init(
                std::span<const uint8_t, 32>(key.data(), 32),
                std::span<const uint8_t, 16>(iv.data(), 16));
            std::memcpy(dir.mac_key.data(), mk.data(), mlen);
            dir.mac_key_len = mlen;
            crypto::secure_wipe(iv.data(), iv.size());
            crypto::secure_wipe(key.data(), key.size());
            crypto::secure_wipe(mk.data(), mk.size());
            return ok;
        }
        return false;
    };

    bool ok = true;
    if (install_tx) ok = ok && install_one(tx_crypto_, c2s_cipher, c2s_mac, 'A', 'C', 'E');
    if (install_rx) ok = ok && install_one(rx_crypto_, s2c_cipher, s2c_mac, 'B', 'D', 'F');
    crypto::secure_wipe(k_enc.mutable_data().data(), k_enc.mutable_data().size());
    return ok;
}

bool SshTransport::perform_kex(
    std::optional<std::vector<uint8_t>> server_kexinit_already_read,
    std::stop_token st,
    std::string& err_out) {
    struct InKexGuard {
        bool& flag;
        explicit InKexGuard(bool& f) : flag(f) { flag = true; }
        ~InKexGuard() { flag = false; }
    } kex_guard(in_kex_);

    static constexpr std::string_view kKexList =
        "curve25519-sha256,curve25519-sha256@libssh.org,ext-info-c,kex-strict-c-v00@openssh.com";
    static constexpr std::string_view kKexListRekey =
        "curve25519-sha256,curve25519-sha256@libssh.org";
    static constexpr std::string_view kHostKeyList =
        "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256";
    static constexpr std::string_view kCipherList =
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr";
    static constexpr std::string_view kMacList =
        "hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha2-512";
    static constexpr std::string_view kCompList = "none";

    // Build client SSH_MSG_KEXINIT
    WireWriter c_kex(384);
    c_kex.write_byte(Msg::KexInit);
    std::array<uint8_t, 16> cookie{};
    if (!crypto::random_bytes(cookie)) {
        err_out = "CSPRNG failed generating KEXINIT cookie.";
        return false;
    }
    c_kex.write_raw(cookie);
    c_kex.write_string(initial_kex_done_ ? kKexListRekey : kKexList);
    c_kex.write_string(kHostKeyList);
    c_kex.write_string(kCipherList); // c2s
    c_kex.write_string(kCipherList); // s2c
    c_kex.write_string(kMacList);    // c2s
    c_kex.write_string(kMacList);    // s2c
    c_kex.write_string(kCompList);   // c2s
    c_kex.write_string(kCompList);   // s2c
    c_kex.write_string("");          // lang c2s
    c_kex.write_string("");          // lang s2c
    c_kex.write_bool(false);         // first_kex_packet_follows
    c_kex.write_u32(0);              // reserved

    if (!send_packet(c_kex.span(), st, err_out)) {
        return false;
    }

    auto parse_disconnect = [&](std::span<const uint8_t> pkt) {
        WireReader drd(pkt.subspan(1));
        uint32_t reason = 0;
        std::string desc;
        (void)drd.read_u32(reason);
        (void)drd.read_string(desc);
        err_out = "Server disconnected (" + std::to_string(reason) + "): " + desc;
    };

    // RFC 4253 §7.1 / §9: helper for receiving KEX protocol packets while cleanly
    // handling interleaved transport messages (IGNORE/DEBUG/UNIMPLEMENTED) and
    // buffering in-flight channel packets that arrived before the peer saw our KEXINIT.
    auto recv_kex_msg = [&](uint8_t expected_msg, bool buffer_in_flight, std::vector<uint8_t>& out_pkt, const char* expected_name) -> bool {
        const auto kex_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (true) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= kex_deadline) {
                err_out = "Timed out waiting for " + std::string(expected_name) + " from server.";
                return false;
            }
            const int rem_ms = std::max(1, static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(kex_deadline - now).count()));
            if (!recv_packet(out_pkt, rem_ms, st, err_out)) return false;
            if (out_pkt.empty()) continue;

            const uint8_t m = out_pkt[0];
            if (m == Msg::Disconnect) {
                parse_disconnect(out_pkt);
                return false;
            }
            if (m == expected_msg) {
                return true;
            }
            if (m == Msg::Ignore || m == Msg::Debug || m == Msg::Unimplemented) {
                if (strict_kex_ && !initial_kex_done_) {
                    err_out = "Strict KEX violation: unexpected message during initial key exchange.";
                    return false;
                }
                continue;
            }
            if (buffer_in_flight && initial_kex_done_) {
                if (deferred_rx_packets_.size() >= kMaxDeferredPackets ||
                    deferred_rx_bytes_ + out_pkt.size() > kMaxDeferredBytes) {
                    err_out = "Too many in-flight packets queued while waiting for server rekey.";
                    return false;
                }
                deferred_rx_bytes_ += out_pkt.size();
                deferred_rx_packets_.push_back(std::move(out_pkt));
                continue;
            }
            err_out = "Expected " + std::string(expected_name) + " from server (got opcode " + std::to_string(m) + ").";
            return false;
        }
    };

    // Receive server SSH_MSG_KEXINIT (buffering any in-flight channel packets during mid-session rekey!)
    std::vector<uint8_t> s_kex;
    if (server_kexinit_already_read.has_value()) {
        s_kex = std::move(*server_kexinit_already_read);
        if (s_kex.empty() || s_kex[0] != Msg::KexInit) {
            err_out = "Expected SSH_MSG_KEXINIT from server.";
            return false;
        }
    } else {
        if (!recv_kex_msg(Msg::KexInit, true, s_kex, "SSH_MSG_KEXINIT")) {
            return false;
        }
    }

    WireReader rd(std::span<const uint8_t>(s_kex).subspan(1));
    std::span<const uint8_t> s_cookie;
    std::string_view s_kex_algs, s_hk_algs, s_enc_c2s, s_enc_s2c, s_mac_c2s, s_mac_s2c, s_comp_c2s, s_comp_s2c;
    std::string_view s_lang1, s_lang2;
    bool first_follows = false;
    uint32_t reserved = 0;
    if (!rd.read_raw(16, s_cookie) ||
        !rd.read_string_view(s_kex_algs) ||
        !rd.read_string_view(s_hk_algs) ||
        !rd.read_string_view(s_enc_c2s) ||
        !rd.read_string_view(s_enc_s2c) ||
        !rd.read_string_view(s_mac_c2s) ||
        !rd.read_string_view(s_mac_s2c) ||
        !rd.read_string_view(s_comp_c2s) ||
        !rd.read_string_view(s_comp_s2c) ||
        !rd.read_string_view(s_lang1) ||
        !rd.read_string_view(s_lang2) ||
        !rd.read_bool(first_follows) ||
        !rd.read_u32(reserved)) {
        err_out = "Malformed server SSH_MSG_KEXINIT.";
        return false;
    }

    if (!initial_kex_done_ && csv_contains(s_kex_algs, "kex-strict-s-v00@openssh.com")) {
        strict_kex_ = true;
        if (rx_seq_ != 1) {
            err_out = "Strict KEX violation: server sent extra packets before KEXINIT.";
            return false;
        }
    }

    const auto kex_alg = negotiate_first(kKexListRekey, s_kex_algs);
    const auto hk_alg = negotiate_first(kHostKeyList, s_hk_algs);
    const auto enc_c2s_name = negotiate_first(kCipherList, s_enc_c2s);
    const auto enc_s2c_name = negotiate_first(kCipherList, s_enc_s2c);
    const auto comp_c2s = negotiate_first(kCompList, s_comp_c2s);
    const auto comp_s2c = negotiate_first(kCompList, s_comp_s2c);

    if (kex_alg.empty() || hk_alg.empty() || enc_c2s_name.empty() || enc_s2c_name.empty() ||
        comp_c2s.empty() || comp_s2c.empty()) {
        err_out = "No mutually supported modern SSH algorithms (requires curve25519-sha256 + Ed25519/ECDSA-P256/RSA-SHA2 + ChaCha20/AES-256).";
        return false;
    }

    const CipherAlgo c2s_cipher = cipher_from_name(enc_c2s_name);
    const CipherAlgo s2c_cipher = cipher_from_name(enc_s2c_name);
    MacAlgo c2s_mac = MacAlgo::None;
    MacAlgo s2c_mac = MacAlgo::None;
    if (!cipher_is_aead(c2s_cipher)) {
        c2s_mac = mac_from_name(negotiate_first(kMacList, s_mac_c2s));
        if (c2s_mac == MacAlgo::None) {
            err_out = "No common c2s MAC algorithm.";
            return false;
        }
    }
    if (!cipher_is_aead(s2c_cipher)) {
        s2c_mac = mac_from_name(negotiate_first(kMacList, s_mac_s2c));
        if (s2c_mac == MacAlgo::None) {
            err_out = "No common s2c MAC algorithm.";
            return false;
        }
    }

    // RFC 4253 Section 7.1: if server sent a guessed KEX packet with wrong algorithm, discard it
    if (first_follows) {
        const auto s_first_kex = split_csv(s_kex_algs);
        const auto s_first_hk = split_csv(s_hk_algs);
        const bool guess_matched =
            !s_first_kex.empty() && s_first_kex.front() == kex_alg &&
            !s_first_hk.empty() && s_first_hk.front() == hk_alg;
        if (!guess_matched) {
            std::vector<uint8_t> discarded;
            if (!recv_packet(discarded, 15000, st, err_out)) return false;
        }
    }

    // Generate ephemeral X25519 keypair
    std::array<uint8_t, 32> eph_priv{}, q_c{};
    if (!crypto::random_bytes(eph_priv)) {
        err_out = "CSPRNG failed generating ephemeral Curve25519 key.";
        return false;
    }
    crypto::x25519_public_key(q_c, eph_priv);

    WireWriter ecdh_init(40);
    ecdh_init.write_byte(Msg::KexEcdhInit);
    ecdh_init.write_bytes(q_c);
    if (!send_packet(ecdh_init.span(), st, err_out)) {
        crypto::secure_wipe(eph_priv.data(), eph_priv.size());
        return false;
    }

    // Receive SSH_MSG_KEX_ECDH_REPLY
    std::vector<uint8_t> reply;
    if (!recv_kex_msg(Msg::KexEcdhReply, false, reply, "SSH_MSG_KEX_ECDH_REPLY")) {
        crypto::secure_wipe(eph_priv.data(), eph_priv.size());
        return false;
    }

    WireReader rrd(std::span<const uint8_t>(reply).subspan(1));
    std::span<const uint8_t> k_s, q_s, sig_h;
    if (!rrd.read_bytes(k_s) || !rrd.read_bytes(q_s) || !rrd.read_bytes(sig_h) || q_s.size() != 32) {
        crypto::secure_wipe(eph_priv.data(), eph_priv.size());
        err_out = "Malformed SSH_MSG_KEX_ECDH_REPLY.";
        return false;
    }

    // Compute X25519 shared secret K (rejecting low-order points)
    std::array<uint8_t, 32> shared_k{};
    const bool dh_ok = crypto::x25519_scalarmult(
        shared_k, eph_priv, std::span<const uint8_t, 32>(q_s.data(), 32));
    crypto::secure_wipe(eph_priv.data(), eph_priv.size());
    if (!dh_ok) {
        err_out = "Invalid Curve25519 peer public key (all-zero shared secret).";
        return false;
    }

    // Compute exchange hash H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || mpint(K))
    WireWriter hash_in(512);
    hash_in.write_string(client_banner_);
    hash_in.write_string(server_banner_);
    hash_in.write_bytes(c_kex.span());
    hash_in.write_bytes(s_kex);
    hash_in.write_bytes(k_s);
    hash_in.write_bytes(q_c);
    hash_in.write_bytes(q_s);
    hash_in.write_mpint_unsigned(shared_k);
    const auto exchange_h = crypto::sha256(hash_in.span());
    crypto::secure_wipe(hash_in.mutable_data().data(), hash_in.mutable_data().size());

    // Cryptographically verify server host key signature over H!
    if (!verify_host_signature(hk_alg, k_s, exchange_h, sig_h)) {
        crypto::secure_wipe(shared_k.data(), shared_k.size());
        err_out = "Server host key signature verification FAILED!";
        return false;
    }

    if (!has_session_id_) {
        session_id_ = exchange_h;
        has_session_id_ = true;

        WireReader hk_rd(k_s);
        std::string key_type;
        (void)hk_rd.read_string(key_type);
        server_host_key_type_ = std::move(key_type);
        server_host_key_blob_.assign(k_s.begin(), k_s.end());
    } else {
        // Security: pin server host key across mid-session rekeying!
        if (!crypto::constant_time_equal(k_s, server_host_key_blob_)) {
            crypto::secure_wipe(shared_k.data(), shared_k.size());
            err_out = "Server host key CHANGED during session rekey (possible MITM)!";
            return false;
        }
    }

    // Send SSH_MSG_NEWKEYS and switch TX keys
    const uint8_t newkeys[1] = {Msg::NewKeys};
    if (!send_packet(newkeys, st, err_out)) {
        crypto::secure_wipe(shared_k.data(), shared_k.size());
        return false;
    }
    if (!derive_and_install_keys(shared_k, exchange_h, c2s_cipher, s2c_cipher, c2s_mac, s2c_mac, true, false)) {
        crypto::secure_wipe(shared_k.data(), shared_k.size());
        err_out = "Failed to install client->server session keys.";
        return false;
    }
    if (strict_kex_ && !initial_kex_done_) {
        tx_seq_ = 0;
    }

    // Receive server SSH_MSG_NEWKEYS and switch RX keys
    std::vector<uint8_t> srv_nk;
    if (!recv_kex_msg(Msg::NewKeys, false, srv_nk, "SSH_MSG_NEWKEYS")) {
        crypto::secure_wipe(shared_k.data(), shared_k.size());
        return false;
    }
    if (!derive_and_install_keys(shared_k, exchange_h, c2s_cipher, s2c_cipher, c2s_mac, s2c_mac, false, true)) {
        crypto::secure_wipe(shared_k.data(), shared_k.size());
        err_out = "Failed to install server->client session keys.";
        return false;
    }
    if (strict_kex_ && !initial_kex_done_) {
        rx_seq_ = 0;
    }

    crypto::secure_wipe(shared_k.data(), shared_k.size());
    bytes_since_kex_ = 0;
    pkts_since_kex_ = 0;
    initial_kex_done_ = true;
    return true;
}

bool SshTransport::connect_and_handshake(
    std::string_view host,
    uint16_t port,
    int timeout_sec,
    std::stop_token st,
    std::string& err_out) {
    close();

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    const std::string host_str(host);
    const std::string port_str = std::to_string(port);
    addrinfo* res = nullptr;
    const int gai = getaddrinfo(host_str.c_str(), port_str.c_str(), &hints, &res);
    if (gai != 0 || !res) {
        err_out = "DNS resolution failed for " + host_str + " (code " + std::to_string(gai) + ").";
        return false;
    }

    SOCKET s = INVALID_SOCKET;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(std::max(1, timeout_sec));

    for (addrinfo* ai = res; ai != nullptr && !st.stop_requested(); ai = ai->ai_next) {
        SOCKET cand = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (cand == INVALID_SOCKET) continue;

        u_long nonblock = 1;
        ioctlsocket(cand, FIONBIO, &nonblock);

        const int rc = ::connect(cand, ai->ai_addr, static_cast<int>(ai->ai_addrlen));
        if (rc == 0) {
            s = cand;
            break;
        }
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            while (!st.stop_requested()) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) break;
                const int rem = std::clamp(
                    static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()),
                    1, 100);
                WSAPOLLFD pfd{};
                pfd.fd = cand;
                pfd.events = POLLWRNORM;
                const int prc = WSAPoll(&pfd, 1, rem);
                if (prc > 0) {
                    int so_err = 0;
                    int len = sizeof(so_err);
                    getsockopt(cand, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &len);
                    if (so_err == 0 && !(pfd.revents & (POLLERR | POLLHUP))) {
                        s = cand;
                    }
                    break;
                }
                if (prc < 0) break;
            }
            if (s != INVALID_SOCKET) break;
        }
        closesocket(cand);
    }
    freeaddrinfo(res);

    if (s == INVALID_SOCKET) {
        err_out = st.stop_requested()
            ? "Connection cancelled."
            : "Could not connect to " + host_str + ":" + port_str + ".";
        return false;
    }

    // Low-latency interactive terminal TCP tuning
    BOOL nodelay = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
    BOOL keepalive = TRUE;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&keepalive), sizeof(keepalive));

    sock_ = static_cast<uintptr_t>(s);
    return handshake_after_connect(timeout_sec, st, err_out);
}

bool SshTransport::connect_and_handshake_via_jump(
    SshTransport& jump_transport,
    std::string_view host,
    uint16_t port,
    int timeout_sec,
    std::stop_token st,
    std::string& err_out) {
    close();
    if (!jump_transport.open_direct_tcpip_channel(host, port, st, err_out)) {
        return false;
    }
    jump_transport_ = &jump_transport;
    return handshake_after_connect(timeout_sec, st, err_out);
}

bool SshTransport::handshake_after_connect(int timeout_sec, std::stop_token st, std::string& err_out) {
    // Send client SSH banner
    const std::string banner_line = client_banner_ + "\r\n";
    if (!send_raw_all(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(banner_line.data()), banner_line.size()),
            st, err_out)) {
        close();
        return false;
    }

    // Read server SSH banner (RFC 4253 Section 4.2)
    server_banner_.clear();
    for (int line_idx = 0; line_idx < 64; ++line_idx) {
        std::string line;
        line.reserve(128);
        while (line.size() < 255) {
            uint8_t ch = 0;
            if (!recv_raw_exact(std::span<uint8_t>(&ch, 1), std::max(5, timeout_sec) * 1000, st, err_out)) {
                close();
                return false;
            }
            if (ch == '\n') break;
            if (ch != '\r') line.push_back(static_cast<char>(ch));
        }
        if (line.starts_with("SSH-2.0-") || line.starts_with("SSH-1.99-")) {
            server_banner_ = std::move(line);
            break;
        }
    }
    if (server_banner_.empty()) {
        err_out = "Remote host did not send a valid SSH-2.0 banner.";
        close();
        return false;
    }

    if (!perform_kex(std::nullopt, st, err_out)) {
        close();
        return false;
    }
    return true;
}

bool SshTransport::request_userauth(std::stop_token st, std::string& err_out) {
    WireWriter w(32);
    w.write_byte(Msg::ServiceRequest);
    w.write_string("ssh-userauth");
    if (!send_packet(w.span(), st, err_out)) return false;

    std::vector<uint8_t> pkt;
    if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
    if (pkt[0] != Msg::ServiceAccept) {
        err_out = "Server rejected ssh-userauth service.";
        return false;
    }
    return true;
}

bool SshTransport::auth_none(
    std::string_view username,
    std::string& allowed_methods_out,
    std::stop_token st,
    std::string& err_out) {
    WireWriter w(64);
    w.write_byte(Msg::UserauthRequest);
    w.write_string(username);
    w.write_string("ssh-connection");
    w.write_string("none");
    if (!send_packet(w.span(), st, err_out)) return false;

    std::vector<uint8_t> pkt;
    if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
    if (pkt[0] == Msg::UserauthSuccess) return true;
    if (pkt[0] == Msg::UserauthFailure) {
        WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
        (void)rd.read_string(allowed_methods_out);
        return false;
    }
    err_out = "Unexpected response to auth 'none'.";
    return false;
}

bool SshTransport::auth_password(
    std::string_view username,
    const SecureString& password,
    std::stop_token st,
    std::string& err_out) {
    WireWriter w(128);
    w.write_byte(Msg::UserauthRequest);
    w.write_string(username);
    w.write_string("ssh-connection");
    w.write_string("password");
    w.write_bool(false);
    w.write_string(password.view());
    const bool sent = send_packet(w.span(), st, err_out);
    crypto::secure_wipe(w.mutable_data().data(), w.mutable_data().size());
    if (!sent) return false;

    std::vector<uint8_t> pkt;
    if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
    return pkt[0] == Msg::UserauthSuccess;
}

bool SshTransport::auth_keyboard_interactive(
    std::string_view username,
    const std::function<std::optional<std::vector<SecureString>>(
        std::string_view name,
        std::string_view instruction,
        const std::vector<KbdIntPrompt>& prompts)>& responder,
    std::stop_token st,
    std::string& err_out) {
    WireWriter w(96);
    w.write_byte(Msg::UserauthRequest);
    w.write_string(username);
    w.write_string("ssh-connection");
    w.write_string("keyboard-interactive");
    w.write_string(""); // language
    w.write_string(""); // submethods
    if (!send_packet(w.span(), st, err_out)) return false;

    while (true) {
        std::vector<uint8_t> pkt;
        if (!recv_packet_filtered(pkt, 30000, st, err_out)) return false;
        if (pkt[0] == Msg::UserauthSuccess) return true;
        if (pkt[0] == Msg::UserauthFailure) return false;
        if (pkt[0] != Msg::UserauthInfoRequest) {
            err_out = "Unexpected packet during keyboard-interactive auth.";
            return false;
        }

        WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
        std::string name, instruction, lang;
        uint32_t num_prompts = 0;
        if (!rd.read_string(name) || !rd.read_string(instruction) ||
            !rd.read_string(lang) || !rd.read_u32(num_prompts) || num_prompts > 16) {
            err_out = "Malformed keyboard-interactive request.";
            return false;
        }
        std::vector<KbdIntPrompt> prompts;
        prompts.reserve(num_prompts);
        for (uint32_t i = 0; i < num_prompts; ++i) {
            KbdIntPrompt p;
            if (!rd.read_string(p.prompt) || !rd.read_bool(p.echo)) {
                err_out = "Malformed keyboard-interactive prompt.";
                return false;
            }
            prompts.push_back(std::move(p));
        }

        std::vector<SecureString> answers;
        if (num_prompts > 0) {
            if (!responder) return false;
            auto resp = responder(name, instruction, prompts);
            if (!resp.has_value() || resp->size() != num_prompts) return false;
            answers = std::move(*resp);
        }

        WireWriter rw(128);
        rw.write_byte(Msg::UserauthInfoResponse);
        rw.write_u32(num_prompts);
        for (const auto& a : answers) {
            rw.write_string(a.view());
        }
        const bool ok = send_packet(rw.span(), st, err_out);
        crypto::secure_wipe(rw.mutable_data().data(), rw.mutable_data().size());
        if (!ok) return false;
    }
}

bool SshTransport::auth_publickey(
    std::string_view username,
    const crypto::SshPrivateKey& key,
    std::stop_token st,
    std::string& err_out) {
    const auto pub_blob = key.ssh_pubkey_blob();

    // Candidate signature algorithms per key type (modern SHA-2 preferred for RSA)
    std::vector<std::string_view> alg_candidates;
    switch (key.kind) {
    case crypto::PrivateKeyKind::Ed25519:
        alg_candidates = {"ssh-ed25519"};
        break;
    case crypto::PrivateKeyKind::Rsa:
        alg_candidates = {"rsa-sha2-512", "rsa-sha2-256"};
        break;
    case crypto::PrivateKeyKind::EcdsaP256:
        alg_candidates = {"ecdsa-sha2-nistp256"};
        break;
    }

    for (std::string_view alg : alg_candidates) {
        // 1. Probe whether server accepts this public key + algorithm
        WireWriter probe(256);
        probe.write_byte(Msg::UserauthRequest);
        probe.write_string(username);
        probe.write_string("ssh-connection");
        probe.write_string("publickey");
        probe.write_bool(false);
        probe.write_string(alg);
        probe.write_bytes(pub_blob);
        if (!send_packet(probe.span(), st, err_out)) return false;

        std::vector<uint8_t> pkt;
        if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
        if (pkt[0] != Msg::UserauthPkOk) {
            continue; // Try next algorithm candidate (e.g. rsa-sha2-256 if rsa-sha2-512 declined)
        }

        // 2. Construct RFC 4252 signed data buffer
        WireWriter tbs(512);
        tbs.write_bytes(session_id_);
        tbs.write_byte(Msg::UserauthRequest);
        tbs.write_string(username);
        tbs.write_string("ssh-connection");
        tbs.write_string("publickey");
        tbs.write_bool(true);
        tbs.write_string(alg);
        tbs.write_bytes(pub_blob);

        // 3. Sign according to key type
        WireWriter sig_blob(600);
        sig_blob.write_string(alg);

        if (key.kind == crypto::PrivateKeyKind::Ed25519) {
            std::array<uint8_t, 64> raw_sig{};
            crypto::ed25519_sign(raw_sig, tbs.span(), key.ed_seed, key.ed_pub);
            sig_blob.write_bytes(raw_sig);
        } else if (key.kind == crypto::PrivateKeyKind::Rsa) {
            auto raw_sig = crypto::rsa_sign_pkcs1(
                key.rsa_n, key.rsa_e, key.rsa_p, key.rsa_q,
                tbs.span(), alg == "rsa-sha2-512");
            if (!raw_sig.has_value()) {
                err_out = "Windows CNG RSA signing failed for key.";
                return false;
            }
            sig_blob.write_bytes(*raw_sig);
        } else if (key.kind == crypto::PrivateKeyKind::EcdsaP256) {
            auto raw_rs = crypto::ecdsa_p256_sign(key.ec_qx, key.ec_qy, key.ec_d, tbs.span());
            if (!raw_rs.has_value()) {
                err_out = "Windows CNG ECDSA-P256 signing failed for key.";
                return false;
            }
            WireWriter rs_inner(80);
            rs_inner.write_mpint_unsigned(std::span<const uint8_t>(raw_rs->data(), 32));
            rs_inner.write_mpint_unsigned(std::span<const uint8_t>(raw_rs->data() + 32, 32));
            sig_blob.write_bytes(rs_inner.span());
        }

        WireWriter req(1024);
        req.write_byte(Msg::UserauthRequest);
        req.write_string(username);
        req.write_string("ssh-connection");
        req.write_string("publickey");
        req.write_bool(true);
        req.write_string(alg);
        req.write_bytes(pub_blob);
        req.write_bytes(sig_blob.span());
        if (!send_packet(req.span(), st, err_out)) return false;

        if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
        if (pkt[0] == Msg::UserauthSuccess) return true;
    }

    return false;
}

bool SshTransport::auth_publickey_agent(
    std::string_view username,
    crypto::WindowsSshAgent& agent,
    const crypto::AgentIdentity& identity,
    std::stop_token st,
    std::string& err_out) {
    // Select modern algorithm & agent signing flags (RFC 8332 for RSA keys)
    struct AlgCandidate {
        std::string alg;
        uint32_t flags;
    };
    std::vector<AlgCandidate> candidates;
    if (identity.key_type == "ssh-rsa") {
        candidates.push_back({"rsa-sha2-512", 4}); // SSH_AGENT_RSA_SHA2_512
        candidates.push_back({"rsa-sha2-256", 2}); // SSH_AGENT_RSA_SHA2_256
    } else {
        candidates.push_back({identity.key_type, 0});
    }

    for (const auto& cand : candidates) {
        // 1. Probe key acceptance
        {
            WireWriter probe(256);
            probe.write_byte(Msg::UserauthRequest);
            probe.write_string(username);
            probe.write_string("ssh-connection");
            probe.write_string("publickey");
            probe.write_bool(false);
            probe.write_string(cand.alg);
            probe.write_bytes(identity.key_blob);
            if (!send_packet(probe.span(), st, err_out)) return false;

            std::vector<uint8_t> pkt;
            if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
            if (pkt[0] != Msg::UserauthPkOk) continue;
        }

        // 2. Ask owning agent (OpenSSH pipe or PuTTY Pageant) to sign
        WireWriter tbs(320);
        tbs.write_bytes(session_id_);
        tbs.write_byte(Msg::UserauthRequest);
        tbs.write_string(username);
        tbs.write_string("ssh-connection");
        tbs.write_string("publickey");
        tbs.write_bool(true);
        tbs.write_string(cand.alg);
        tbs.write_bytes(identity.key_blob);

        auto sig_blob = agent.sign(identity.key_blob, tbs.span(), cand.flags, identity.source);
        if (!sig_blob.has_value()) continue;

        WireWriter req(512);
        req.write_byte(Msg::UserauthRequest);
        req.write_string(username);
        req.write_string("ssh-connection");
        req.write_string("publickey");
        req.write_bool(true);
        req.write_string(cand.alg);
        req.write_bytes(identity.key_blob);
        req.write_bytes(*sig_blob);
        if (!send_packet(req.span(), st, err_out)) return false;

        std::vector<uint8_t> pkt;
        if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
        if (pkt[0] == Msg::UserauthSuccess) return true;
    }

    return false;
}

bool SshTransport::open_shell(
    std::string_view term_type,
    int cols,
    int rows,
    std::stop_token st,
    std::string& err_out,
    bool request_agent_forwarding) {
    shell_ch_.reset(0);
    agent_channels_.clear();
    agent_forwarding_enabled_ = false;

    // 1. SSH_MSG_CHANNEL_OPEN "session"
    {
        WireWriter w(64);
        w.write_byte(Msg::ChannelOpen);
        w.write_string("session");
        w.write_u32(shell_ch_.local_id);
        w.write_u32(shell_ch_.local_window);
        w.write_u32(kMaxLocalPacket);
        if (!send_packet(w.span(), st, err_out)) return false;

        std::vector<uint8_t> pkt;
        if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
        if (pkt[0] != Msg::ChannelOpenConfirm) {
            err_out = "Server refused to open session channel.";
            return false;
        }
        WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
        uint32_t recipient = 0;
        if (!rd.read_u32(recipient) ||
            !rd.read_u32(shell_ch_.remote_id) ||
            !rd.read_u32(shell_ch_.remote_window) ||
            !rd.read_u32(shell_ch_.remote_max_packet)) {
            err_out = "Malformed CHANNEL_OPEN_CONFIRMATION.";
            return false;
        }
        shell_ch_.remote_max_packet = std::clamp<uint32_t>(shell_ch_.remote_max_packet, 1024, 65536);
        shell_ch_.open = true;
    }

    // 2. Request PTY ("pty-req")
    {
        WireWriter w(96);
        w.write_byte(Msg::ChannelRequest);
        w.write_u32(shell_ch_.remote_id);
        w.write_string("pty-req");
        w.write_bool(true); // want_reply
        w.write_string(term_type);
        w.write_u32(static_cast<uint32_t>(std::max(1, cols)));
        w.write_u32(static_cast<uint32_t>(std::max(1, rows)));
        w.write_u32(0); // pixel width
        w.write_u32(0); // pixel height
        const uint8_t tty_end[1] = {0}; // TTY_OP_END
        w.write_bytes(tty_end);
        if (!send_packet(w.span(), st, err_out)) return false;

        while (true) {
            std::vector<uint8_t> pkt;
            if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
            if (pkt[0] == Msg::ChannelSuccess) break;
            if (pkt[0] == Msg::ChannelFailure) {
                err_out = "Server rejected PTY request.";
                return false;
            }
            if (!handle_channel_packet(pkt, nullptr, nullptr, st, err_out)) return false;
        }
    }

    // 2b. Optional SSH Agent Forwarding ("auth-agent-req@openssh.com") before starting shell
    if (request_agent_forwarding) {
        WireWriter w(64);
        w.write_byte(Msg::ChannelRequest);
        w.write_u32(shell_ch_.remote_id);
        w.write_string("auth-agent-req@openssh.com");
        w.write_bool(true);
        if (!send_packet(w.span(), st, err_out)) return false;

        while (true) {
            std::vector<uint8_t> pkt;
            if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
            if (pkt[0] == Msg::ChannelSuccess) {
                agent_forwarding_enabled_ = true;
                break;
            }
            if (pkt[0] == Msg::ChannelFailure) {
                // Server policy declined agent forwarding; continue opening shell normally
                agent_forwarding_enabled_ = false;
                break;
            }
            if (!handle_channel_packet(pkt, nullptr, nullptr, st, err_out)) return false;
        }
    }

    // 3. Request interactive shell ("shell")
    {
        WireWriter w(64);
        w.write_byte(Msg::ChannelRequest);
        w.write_u32(shell_ch_.remote_id);
        w.write_string("shell");
        w.write_bool(true);
        if (!send_packet(w.span(), st, err_out)) return false;

        while (true) {
            std::vector<uint8_t> pkt;
            if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
            if (pkt[0] == Msg::ChannelSuccess) break;
            if (pkt[0] == Msg::ChannelFailure) {
                err_out = "Server rejected shell request.";
                return false;
            }
            if (!handle_channel_packet(pkt, nullptr, nullptr, st, err_out)) return false;
        }
    }

    return true;
}

bool SshTransport::open_sftp_channel(
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::stop_token st,
    std::string& err_out,
    std::string_view jump_exec_cmd,
    bool request_agent_forward) {
    if (sftp_open()) return true;
    if (!is_connected() || shell_ch_.closed) {
        err_out = "SSH connection is not active.";
        return false;
    }

    const uint32_t lid = allocate_local_channel_id();
    sftp_ch_.reset(lid);
    sftp_stderr_.clear();

    // 1. SSH_MSG_CHANNEL_OPEN "session" for multiplexed SFTP channel
    {
        WireWriter w(64);
        w.write_byte(Msg::ChannelOpen);
        w.write_string("session");
        w.write_u32(sftp_ch_.local_id);
        w.write_u32(sftp_ch_.local_window);
        w.write_u32(kMaxLocalPacket);
        if (!send_packet(w.span(), st, err_out)) return false;

        while (true) {
            std::vector<uint8_t> pkt;
            if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
            if (pkt[0] == Msg::ChannelOpenConfirm) {
                WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
                uint32_t recipient = 0;
                if (!rd.read_u32(recipient) || recipient != sftp_ch_.local_id ||
                    !rd.read_u32(sftp_ch_.remote_id) ||
                    !rd.read_u32(sftp_ch_.remote_window) ||
                    !rd.read_u32(sftp_ch_.remote_max_packet)) {
                    err_out = "Malformed CHANNEL_OPEN_CONFIRMATION for SFTP.";
                    return false;
                }
                sftp_ch_.remote_max_packet = std::clamp<uint32_t>(sftp_ch_.remote_max_packet, 1024, 65536);
                sftp_ch_.open = true;
                break;
            }
            if (pkt[0] == Msg::ChannelOpenFailure) {
                err_out = "Server refused to open SFTP session channel.";
                return false;
            }
            if (!handle_channel_packet(pkt, &on_shell_data, nullptr, st, err_out)) return false;
        }
    }

    // 2. Either request direct SFTP subsystem ("subsystem" = "sftp") OR agent-forwarded jump exec ("ssh -s target sftp")
    if (jump_exec_cmd.empty()) {
        WireWriter w(64);
        w.write_byte(Msg::ChannelRequest);
        w.write_u32(sftp_ch_.remote_id);
        w.write_string("subsystem");
        w.write_bool(true);
        w.write_string("sftp");
        if (!send_packet(w.span(), st, err_out)) {
            close_sftp_channel();
            return false;
        }

        while (true) {
            std::vector<uint8_t> pkt;
            if (!recv_packet_filtered(pkt, 15000, st, err_out)) {
                close_sftp_channel();
                return false;
            }
            if (pkt[0] == Msg::ChannelSuccess) {
                WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
                uint32_t recip = 0;
                if (rd.read_u32(recip) && recip == sftp_ch_.local_id) break;
            }
            if (pkt[0] == Msg::ChannelFailure) {
                WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
                uint32_t recip = 0;
                if (rd.read_u32(recip) && recip == sftp_ch_.local_id) {
                    err_out = "Server does not allow the SFTP subsystem.";
                    close_sftp_channel();
                    return false;
                }
            }
            if (!handle_channel_packet(pkt, &on_shell_data, nullptr, st, err_out)) {
                close_sftp_channel();
                return false;
            }
        }
    } else {
        // Request agent forwarding on the SFTP jump session channel only when hopping via nested `ssh`
        if (request_agent_forward && agent_forward_handler_) {
            WireWriter aw(64);
            aw.write_byte(Msg::ChannelRequest);
            aw.write_u32(sftp_ch_.remote_id);
            aw.write_string("auth-agent-req@openssh.com");
            aw.write_bool(true);
            if (!send_packet(aw.span(), st, err_out)) {
                close_sftp_channel();
                return false;
            }
            while (true) {
                std::vector<uint8_t> pkt;
                if (!recv_packet_filtered(pkt, 15000, st, err_out)) {
                    close_sftp_channel();
                    return false;
                }
                if (pkt[0] == Msg::ChannelSuccess) {
                    WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
                    uint32_t recip = 0;
                    if (rd.read_u32(recip) && recip == sftp_ch_.local_id) {
                        agent_forwarding_enabled_ = true;
                        break;
                    }
                }
                if (pkt[0] == Msg::ChannelFailure) {
                    WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
                    uint32_t recip = 0;
                    if (rd.read_u32(recip) && recip == sftp_ch_.local_id) {
                        break; // Continue even if bastion declined agent forwarding (bastion may have its own key)
                    }
                }
                if (!handle_channel_packet(pkt, &on_shell_data, nullptr, st, err_out)) {
                    close_sftp_channel();
                    return false;
                }
            }
        }

        // Launch jumped SFTP over bastion's ssh client ("exec")
        WireWriter ew(jump_exec_cmd.size() + 32);
        ew.write_byte(Msg::ChannelRequest);
        ew.write_u32(sftp_ch_.remote_id);
        ew.write_string("exec");
        ew.write_bool(true);
        ew.write_string(jump_exec_cmd);
        if (!send_packet(ew.span(), st, err_out)) {
            close_sftp_channel();
            return false;
        }
        while (true) {
            std::vector<uint8_t> pkt;
            if (!recv_packet_filtered(pkt, 15000, st, err_out)) {
                close_sftp_channel();
                return false;
            }
            if (pkt[0] == Msg::ChannelSuccess) {
                WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
                uint32_t recip = 0;
                if (rd.read_u32(recip) && recip == sftp_ch_.local_id) break;
            }
            if (pkt[0] == Msg::ChannelFailure) {
                WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
                uint32_t recip = 0;
                if (rd.read_u32(recip) && recip == sftp_ch_.local_id) {
                    err_out = "Bastion server refused SFTP jump exec request.";
                    close_sftp_channel();
                    return false;
                }
            }
            if (!handle_channel_packet(pkt, &on_shell_data, nullptr, st, err_out)) {
                close_sftp_channel();
                return false;
            }
        }
    }

    return true;
}

void SshTransport::close_sftp_channel() noexcept {
    if (is_connected() && sftp_ch_.open && !sftp_ch_.closed) {
        std::stop_source dummy;
        std::string ignored;
        WireWriter eof(8);
        eof.write_byte(Msg::ChannelEof);
        eof.write_u32(sftp_ch_.remote_id);
        (void)send_packet(eof.span(), dummy.get_token(), ignored);

        WireWriter cl(8);
        cl.write_byte(Msg::ChannelClose);
        cl.write_u32(sftp_ch_.remote_id);
        (void)send_packet(cl.span(), dummy.get_token(), ignored);
    }
    sftp_ch_.open = false;
    sftp_ch_.closed = true;
    sftp_ch_.queued_tx.clear();
}

bool SshTransport::open_direct_tcpip_channel(
    std::string_view dest_host,
    uint16_t dest_port,
    std::stop_token st,
    std::string& err_out) {
    if (!is_connected()) {
        err_out = "Jump host transport is not connected.";
        return false;
    }
    close_direct_tcpip_channel();

    const uint32_t lid = allocate_local_channel_id();
    tunnel_ch_.reset(lid);
    tunnel_rx_.clear();
    tunnel_rx_off_ = 0;

    WireWriter w(dest_host.size() + 64);
    w.write_byte(Msg::ChannelOpen);
    w.write_string("direct-tcpip");
    w.write_u32(tunnel_ch_.local_id);
    w.write_u32(tunnel_ch_.local_window);
    w.write_u32(kMaxLocalPacket);
    w.write_string(dest_host);
    w.write_u32(static_cast<uint32_t>(dest_port));
    w.write_string("127.0.0.1");
    w.write_u32(0);
    if (!send_packet(w.span(), st, err_out)) return false;

    while (true) {
        std::vector<uint8_t> pkt;
        if (!recv_packet_filtered(pkt, 15000, st, err_out)) return false;
        if (pkt[0] == Msg::ChannelOpenConfirm) {
            WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
            uint32_t recipient = 0;
            if (!rd.read_u32(recipient) || recipient != tunnel_ch_.local_id ||
                !rd.read_u32(tunnel_ch_.remote_id) ||
                !rd.read_u32(tunnel_ch_.remote_window) ||
                !rd.read_u32(tunnel_ch_.remote_max_packet)) {
                err_out = "Malformed CHANNEL_OPEN_CONFIRMATION for direct-tcpip tunnel.";
                return false;
            }
            tunnel_ch_.remote_max_packet = std::clamp<uint32_t>(tunnel_ch_.remote_max_packet, 1024, 65536);
            tunnel_ch_.open = true;
            return true;
        }
        if (pkt[0] == Msg::ChannelOpenFailure) {
            WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
            uint32_t recipient = 0, reason = 0;
            std::string desc;
            (void)rd.read_u32(recipient);
            (void)rd.read_u32(reason);
            (void)rd.read_string(desc);
            err_out = "Jump host refused direct-tcpip tunnel to " + std::string(dest_host) + ":" +
                      std::to_string(dest_port) + (desc.empty() ? "." : (" (" + desc + ")."));
            return false;
        }
        if (!handle_channel_packet(pkt, nullptr, nullptr, st, err_out)) return false;
    }
}

void SshTransport::close_direct_tcpip_channel() noexcept {
    if (is_connected() && tunnel_ch_.open && !tunnel_ch_.closed) {
        std::stop_source dummy;
        std::string ignored;
        WireWriter eof(8);
        eof.write_byte(Msg::ChannelEof);
        eof.write_u32(tunnel_ch_.remote_id);
        (void)send_packet(eof.span(), dummy.get_token(), ignored);

        WireWriter cl(8);
        cl.write_byte(Msg::ChannelClose);
        cl.write_u32(tunnel_ch_.remote_id);
        (void)send_packet(cl.span(), dummy.get_token(), ignored);
    }
    tunnel_ch_.open = false;
    tunnel_ch_.closed = true;
    tunnel_ch_.queued_tx.clear();
    tunnel_rx_.clear();
    tunnel_rx_off_ = 0;
}

bool SshTransport::pump_tunnel_packet(int timeout_ms, std::stop_token st, std::string& err_out) {
    std::vector<uint8_t> pkt;
    const auto res = recv_one_packet_filtered(pkt, timeout_ms, st, err_out);
    if (res == RecvPacketResult::Error) return false;
    if (res == RecvPacketResult::HandledTransport) return true;
    return handle_channel_packet(pkt, nullptr, nullptr, st, err_out);
}

bool SshTransport::tunnel_send(std::span<const uint8_t> data, std::stop_token st, std::string& err_out) {
    if (!tunnel_open()) {
        err_out = "Jump tunnel channel is closed.";
        return false;
    }
    if (!send_data_on_channel(tunnel_ch_, data, st, err_out)) return false;
    while (!tunnel_ch_.queued_tx.empty() && tunnel_open() && !st.stop_requested()) {
        if (!deferred_rx_packets_.empty()) {
            if (!pump_tunnel_packet(5000, st, err_out)) return false;
        } else {
            const int r = wait_readable(25, st);
            if (r < 0) {
                err_out = "Jump host connection lost while sending.";
                return false;
            }
            if (r > 0) {
                if (!pump_tunnel_packet(5000, st, err_out)) return false;
            }
        }
        if (tunnel_ch_.remote_window > 0) {
            if (!send_data_on_channel(tunnel_ch_, {}, st, err_out)) return false;
        }
    }
    return tunnel_ch_.queued_tx.empty();
}

int SshTransport::tunnel_wait_readable(int timeout_ms, std::stop_token st) {
    if (tunnel_rx_off_ < tunnel_rx_.size()) return 1;
    if (!tunnel_open()) return -1;

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(0, timeout_ms));
    while (!st.stop_requested()) {
        if (tunnel_rx_off_ < tunnel_rx_.size()) return 1;
        if (!tunnel_open()) return -1;

        int rem_ms = 0;
        if (timeout_ms > 0) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return 0;
            rem_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            rem_ms = std::clamp(rem_ms, 1, 50);
        }
        if (deferred_rx_packets_.empty()) {
            const int r = wait_readable(rem_ms, st);
            if (r < 0) return -1;
            if (r == 0) {
                if (timeout_ms == 0) return 0;
                continue;
            }
        }
        std::string ignored;
        if (!pump_tunnel_packet(5000, st, ignored)) return -1;
        if (tunnel_rx_off_ < tunnel_rx_.size()) return 1;
        if (!tunnel_open()) return -1;
        if (timeout_ms == 0) return 0;
    }
    return -1;
}

bool SshTransport::tunnel_recv_exact(std::span<uint8_t> out, int timeout_ms, std::stop_token st, std::string& err_out) {
    size_t got = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));
    while (got < out.size()) {
        if (st.stop_requested()) {
            err_out = "Cancelled.";
            return false;
        }
        const size_t avail = tunnel_rx_.size() - tunnel_rx_off_;
        if (avail > 0) {
            const size_t take = std::min(avail, out.size() - got);
            std::memcpy(out.data() + got, tunnel_rx_.data() + tunnel_rx_off_, take);
            tunnel_rx_off_ += take;
            got += take;
            if (tunnel_rx_off_ >= tunnel_rx_.size()) {
                tunnel_rx_.clear();
                tunnel_rx_off_ = 0;
            } else if (tunnel_rx_off_ > 65536) {
                tunnel_rx_.erase(tunnel_rx_.begin(), tunnel_rx_.begin() + static_cast<ptrdiff_t>(tunnel_rx_off_));
                tunnel_rx_off_ = 0;
            }
            continue;
        }
        if (!tunnel_open()) {
            err_out = "Remote host closed tunneled connection.";
            return false;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            err_out = "Timed out waiting for tunneled server data.";
            return false;
        }
        const int rem = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        const int r = tunnel_wait_readable(rem, st);
        if (r < 0) {
            err_out = st.stop_requested() ? "Cancelled." : "Jump host closed tunneled connection.";
            return false;
        }
        if (r == 0) {
            err_out = "Timed out waiting for tunneled server data.";
            return false;
        }
    }
    return true;
}

bool SshTransport::send_data_on_channel(ChannelState& ch, std::span<const uint8_t> data, std::stop_token st, std::string& err_out) {
    if (!ch.open || ch.closed) return false;
    if (!maybe_rekey(st, err_out)) return false;
    if (!data.empty()) {
        ch.queued_tx.insert(ch.queued_tx.end(), data.begin(), data.end());
    }

    size_t offset = 0;
    while (offset < ch.queued_tx.size() && ch.remote_window > 0) {
        const size_t chunk = std::min<size_t>({
            ch.queued_tx.size() - offset,
            static_cast<size_t>(ch.remote_window),
            static_cast<size_t>(ch.remote_max_packet),
        });
        WireWriter w(chunk + 16);
        w.write_byte(Msg::ChannelData);
        w.write_u32(ch.remote_id);
        w.write_bytes(std::span<const uint8_t>(ch.queued_tx.data() + offset, chunk));
        if (!send_packet(w.span(), st, err_out)) return false;
        ch.remote_window -= static_cast<uint32_t>(chunk);
        offset += chunk;
    }
    if (offset > 0) {
        ch.queued_tx.erase(ch.queued_tx.begin(), ch.queued_tx.begin() + static_cast<ptrdiff_t>(offset));
    }
    return true;
}

bool SshTransport::send_channel_data(std::span<const uint8_t> data, std::stop_token st, std::string& err_out) {
    return send_data_on_channel(shell_ch_, data, st, err_out);
}

bool SshTransport::send_sftp_data(
    std::span<const uint8_t> data,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    const std::function<void(std::span<const uint8_t>)>& on_sftp_data,
    std::stop_token st,
    std::string& err_out) {
    if (!send_data_on_channel(sftp_ch_, data, st, err_out)) return false;
    // If the peer's SFTP channel window is full, pump incoming packets (WINDOW_ADJUST + shell/SFTP RX)
    // until all SFTP bytes are flushed so large uploads never stall!
    while (!sftp_ch_.queued_tx.empty() && sftp_open() && !st.stop_requested()) {
        if (!poll_channel(25, on_shell_data, st, err_out, on_sftp_data)) {
            return false;
        }
        if (sftp_ch_.remote_window > 0) {
            if (!send_data_on_channel(sftp_ch_, {}, st, err_out)) return false;
        }
    }
    return sftp_ch_.queued_tx.empty();
}

bool SshTransport::send_window_change(int cols, int rows, std::stop_token st, std::string& err_out) {
    if (!shell_ch_.open || shell_ch_.closed) return false;
    WireWriter w(64);
    w.write_byte(Msg::ChannelRequest);
    w.write_u32(shell_ch_.remote_id);
    w.write_string("window-change");
    w.write_bool(false);
    w.write_u32(static_cast<uint32_t>(std::max(1, cols)));
    w.write_u32(static_cast<uint32_t>(std::max(1, rows)));
    w.write_u32(0);
    w.write_u32(0);
    return send_packet(w.span(), st, err_out);
}

bool SshTransport::send_keepalive(std::stop_token st, std::string& err_out) {
    WireWriter w(32);
    w.write_byte(Msg::Ignore);
    w.write_string("zt-keepalive");
    return send_packet(w.span(), st, err_out);
}

void SshTransport::send_disconnect_graceful() noexcept {
    if (!is_connected()) return;
    close_sftp_channel();
    close_direct_tcpip_channel();
    std::stop_source dummy;
    std::string ignored;
    for (const auto& ac : agent_channels_) {
        if (ac.ch.open && !ac.ch.closed) {
            WireWriter cl(8);
            cl.write_byte(Msg::ChannelClose);
            cl.write_u32(ac.ch.remote_id);
            (void)send_packet(cl.span(), dummy.get_token(), ignored);
        }
    }
    agent_channels_.clear();
    if (shell_ch_.open && !shell_ch_.closed) {
        WireWriter eof(8);
        eof.write_byte(Msg::ChannelEof);
        eof.write_u32(shell_ch_.remote_id);
        (void)send_packet(eof.span(), dummy.get_token(), ignored);

        WireWriter cl(8);
        cl.write_byte(Msg::ChannelClose);
        cl.write_u32(shell_ch_.remote_id);
        (void)send_packet(cl.span(), dummy.get_token(), ignored);
    }
    WireWriter disc(32);
    disc.write_byte(Msg::Disconnect);
    disc.write_u32(11); // SSH_DISCONNECT_BY_APPLICATION
    disc.write_string("Client closed session");
    disc.write_string("");
    (void)send_packet(disc.span(), dummy.get_token(), ignored);
}

bool SshTransport::handle_agent_channel_data(
    AgentChannel& ac,
    std::span<const uint8_t> data,
    std::stop_token st,
    std::string& err_out) {
    if (data.empty()) return true;
    if (ac.rx_buf.size() + data.size() > kMaxAgentFrameLen + 4) {
        ac.ch.closed = true;
        WireWriter cl(8);
        cl.write_byte(Msg::ChannelClose);
        cl.write_u32(ac.ch.remote_id);
        (void)send_packet(cl.span(), st, err_out);
        return true;
    }
    ac.rx_buf.insert(ac.rx_buf.end(), data.begin(), data.end());

    while (ac.rx_buf.size() >= 4) {
        const uint32_t frame_len =
            (static_cast<uint32_t>(ac.rx_buf[0]) << 24) |
            (static_cast<uint32_t>(ac.rx_buf[1]) << 16) |
            (static_cast<uint32_t>(ac.rx_buf[2]) << 8) |
            static_cast<uint32_t>(ac.rx_buf[3]);
        if (frame_len == 0 || frame_len > kMaxAgentFrameLen) {
            ac.ch.closed = true;
            WireWriter cl(8);
            cl.write_byte(Msg::ChannelClose);
            cl.write_u32(ac.ch.remote_id);
            (void)send_packet(cl.span(), st, err_out);
            return true;
        }
        if (ac.rx_buf.size() < 4u + frame_len) {
            break;
        }

        std::vector<uint8_t> req(
            ac.rx_buf.begin() + 4,
            ac.rx_buf.begin() + 4 + static_cast<ptrdiff_t>(frame_len));
        ac.rx_buf.erase(ac.rx_buf.begin(), ac.rx_buf.begin() + 4 + static_cast<ptrdiff_t>(frame_len));

        std::vector<uint8_t> resp;
        if (agent_forward_handler_) {
            agent_forward_handler_(req, resp);
        }
        if (resp.empty()) {
            resp.push_back(5); // SSH_AGENT_FAILURE
        }

        const uint32_t resp_len = static_cast<uint32_t>(resp.size());
        std::vector<uint8_t> framed(4 + resp.size());
        framed[0] = static_cast<uint8_t>((resp_len >> 24) & 0xFF);
        framed[1] = static_cast<uint8_t>((resp_len >> 16) & 0xFF);
        framed[2] = static_cast<uint8_t>((resp_len >> 8) & 0xFF);
        framed[3] = static_cast<uint8_t>(resp_len & 0xFF);
        std::memcpy(framed.data() + 4, resp.data(), resp.size());

        if (!send_data_on_channel(ac.ch, framed, st, err_out)) {
            return false;
        }
    }
    return true;
}

bool SshTransport::handle_channel_packet(
    std::span<const uint8_t> pkt,
    const std::function<void(std::span<const uint8_t>)>* on_shell_data,
    const std::function<void(std::span<const uint8_t>)>* on_sftp_data,
    std::stop_token st,
    std::string& err_out) {
    if (pkt.empty()) return true;
    const uint8_t msg = pkt[0];
    WireReader rd(pkt.subspan(1));

    auto find_agent_idx = [&](uint32_t lid) -> ptrdiff_t {
        for (size_t i = 0; i < agent_channels_.size(); ++i) {
            if (agent_channels_[i].ch.open && agent_channels_[i].ch.local_id == lid) {
                return static_cast<ptrdiff_t>(i);
            }
        }
        return -1;
    };

    auto channel_for_id = [&](uint32_t lid) -> ChannelState* {
        if (shell_ch_.open && lid == shell_ch_.local_id) return &shell_ch_;
        if (sftp_ch_.open && lid == sftp_ch_.local_id) return &sftp_ch_;
        if (tunnel_ch_.open && lid == tunnel_ch_.local_id) return &tunnel_ch_;
        const ptrdiff_t aidx = find_agent_idx(lid);
        if (aidx >= 0) return &agent_channels_[static_cast<size_t>(aidx)].ch;
        return nullptr;
    };

    auto replenish_window = [&](ChannelState& ch, size_t consumed) -> bool {
        ch.local_window = (consumed < ch.local_window) ? (ch.local_window - static_cast<uint32_t>(consumed)) : 0;
        if (ch.local_window < kInitialLocalWindow / 2) {
            const uint32_t add = kInitialLocalWindow - ch.local_window;
            ch.local_window += add;
            WireWriter wa(16);
            wa.write_byte(Msg::ChannelWindowAdjust);
            wa.write_u32(ch.remote_id);
            wa.write_u32(add);
            if (!send_packet(wa.span(), st, err_out)) return false;
        }
        return true;
    };

    switch (msg) {
    case Msg::ChannelOpen: {
        std::string ch_type;
        uint32_t remote_id = 0, remote_win = 0, remote_max_pkt = 0;
        if (!rd.read_string(ch_type) || !rd.read_u32(remote_id) ||
            !rd.read_u32(remote_win) || !rd.read_u32(remote_max_pkt)) {
            return true;
        }

        const bool allow_agent =
            agent_forwarding_enabled_ &&
            agent_forward_handler_ &&
            (ch_type == "auth-agent@openssh.com") &&
            (agent_channels_.size() < kMaxAgentChannels);

        if (!allow_agent) {
            WireWriter fail(64);
            fail.write_byte(Msg::ChannelOpenFailure);
            fail.write_u32(remote_id);
            fail.write_u32(1); // SSH_OPEN_ADMINISTRATIVELY_PROHIBITED
            fail.write_string(agent_forwarding_enabled_ ? "Channel not permitted or limit reached"
                                                        : "Agent forwarding disabled");
            fail.write_string("");
            return send_packet(fail.span(), st, err_out);
        }

        AgentChannel ac;
        ac.ch.reset(allocate_local_channel_id());
        ac.ch.remote_id = remote_id;
        ac.ch.remote_window = remote_win;
        ac.ch.remote_max_packet = std::clamp<uint32_t>(remote_max_pkt, 1024, 65536);
        ac.ch.open = true;

        WireWriter ok(24);
        ok.write_byte(Msg::ChannelOpenConfirm);
        ok.write_u32(ac.ch.remote_id);
        ok.write_u32(ac.ch.local_id);
        ok.write_u32(ac.ch.local_window);
        ok.write_u32(kMaxLocalPacket);
        if (!send_packet(ok.span(), st, err_out)) return false;

        agent_channels_.push_back(std::move(ac));
        return true;
    }
    case Msg::ChannelData: {
        uint32_t lid = 0;
        std::span<const uint8_t> data;
        if (!rd.read_u32(lid) || !rd.read_bytes(data)) return false;
        const ptrdiff_t aidx = find_agent_idx(lid);
        if (aidx >= 0) {
            auto& ac = agent_channels_[static_cast<size_t>(aidx)];
            if (!handle_agent_channel_data(ac, data, st, err_out)) return false;
            if (ac.ch.closed) {
                agent_channels_.erase(agent_channels_.begin() + aidx);
                return true;
            }
            return replenish_window(ac.ch, data.size());
        }
        ChannelState* ch = channel_for_id(lid);
        if (!ch) return true;
        if (!data.empty()) {
            if (ch == &shell_ch_ && on_shell_data && *on_shell_data) (*on_shell_data)(data);
            else if (ch == &sftp_ch_ && on_sftp_data && *on_sftp_data) (*on_sftp_data)(data);
            else if (ch == &tunnel_ch_) tunnel_rx_.insert(tunnel_rx_.end(), data.begin(), data.end());
        }
        return replenish_window(*ch, data.size());
    }
    case Msg::ChannelExtendedData: {
        uint32_t lid = 0, dtype = 0;
        std::span<const uint8_t> data;
        if (!rd.read_u32(lid) || !rd.read_u32(dtype) || !rd.read_bytes(data)) return false;
        ChannelState* ch = channel_for_id(lid);
        if (!ch) return true;
        // Only deliver extended data (stderr) to shell; capture SFTP stderr for diagnostics without corrupting binary framing!
        if (ch == &shell_ch_ && !data.empty() && on_shell_data && *on_shell_data) {
            (*on_shell_data)(data);
        } else if (ch == &sftp_ch_ && !data.empty() && sftp_stderr_.size() < 512) {
            const size_t take = std::min(data.size(), 512 - sftp_stderr_.size());
            sftp_stderr_.append(reinterpret_cast<const char*>(data.data()), take);
        }
        return replenish_window(*ch, data.size());
    }
    case Msg::ChannelWindowAdjust: {
        uint32_t lid = 0, add = 0;
        if (rd.read_u32(lid) && rd.read_u32(add)) {
            const ptrdiff_t aidx = find_agent_idx(lid);
            if (aidx >= 0) {
                auto& ac = agent_channels_[static_cast<size_t>(aidx)];
                ac.ch.remote_window += add;
                if (!ac.ch.queued_tx.empty()) {
                    if (!send_data_on_channel(ac.ch, {}, st, err_out)) return false;
                }
                // If peer already sent EOF and all queued agent reply bytes just flushed, close cleanly now
                if (ac.ch.eof && ac.ch.queued_tx.empty()) {
                    if (!ac.ch.closed) {
                        ac.ch.closed = true;
                        WireWriter eof_pkt(8);
                        eof_pkt.write_byte(Msg::ChannelEof);
                        eof_pkt.write_u32(ac.ch.remote_id);
                        (void)send_packet(eof_pkt.span(), st, err_out);

                        WireWriter cl(8);
                        cl.write_byte(Msg::ChannelClose);
                        cl.write_u32(ac.ch.remote_id);
                        (void)send_packet(cl.span(), st, err_out);
                    }
                    agent_channels_.erase(agent_channels_.begin() + aidx);
                }
                return true;
            }
            if (ChannelState* ch = channel_for_id(lid)) {
                ch->remote_window += add;
                if (!ch->queued_tx.empty()) {
                    return send_data_on_channel(*ch, {}, st, err_out);
                }
            }
        }
        return true;
    }
    case Msg::ChannelEof: {
        uint32_t lid = 0;
        if (rd.read_u32(lid)) {
            // OpenSSH sshd sends SSH_MSG_CHANNEL_EOF when the remote client closes $SSH_AUTH_SOCK
            // and waits for our EOF+CLOSE before sending SSH_MSG_CHANNEL_CLOSE. Completing the close
            // immediately prevents leaked half-closed channels from exhausting kMaxAgentChannels!
            const ptrdiff_t aidx = find_agent_idx(lid);
            if (aidx >= 0) {
                auto& ac = agent_channels_[static_cast<size_t>(aidx)];
                ac.ch.eof = true;
                if (ac.ch.queued_tx.empty()) {
                    if (!ac.ch.closed) {
                        ac.ch.closed = true;
                        WireWriter eof_pkt(8);
                        eof_pkt.write_byte(Msg::ChannelEof);
                        eof_pkt.write_u32(ac.ch.remote_id);
                        (void)send_packet(eof_pkt.span(), st, err_out);

                        WireWriter cl(8);
                        cl.write_byte(Msg::ChannelClose);
                        cl.write_u32(ac.ch.remote_id);
                        (void)send_packet(cl.span(), st, err_out);
                    }
                    agent_channels_.erase(agent_channels_.begin() + aidx);
                }
                return true;
            }
            if (ChannelState* ch = channel_for_id(lid)) {
                ch->eof = true;
            }
        }
        return true;
    }
    case Msg::ChannelClose: {
        uint32_t lid = 0;
        if (rd.read_u32(lid)) {
            const ptrdiff_t aidx = find_agent_idx(lid);
            if (aidx >= 0) {
                auto& ac = agent_channels_[static_cast<size_t>(aidx)];
                if (!ac.ch.closed) {
                    ac.ch.closed = true;
                    WireWriter cl(8);
                    cl.write_byte(Msg::ChannelClose);
                    cl.write_u32(ac.ch.remote_id);
                    (void)send_packet(cl.span(), st, err_out);
                }
                agent_channels_.erase(agent_channels_.begin() + aidx);
                return true;
            }
            if (ChannelState* ch = channel_for_id(lid)) {
                ch->closed = true;
                if (ch == &sftp_ch_ || ch == &tunnel_ch_) {
                    // Send reciprocal close for SFTP / direct-tcpip tunnel without terminating the shell!
                    WireWriter cl(8);
                    cl.write_byte(Msg::ChannelClose);
                    cl.write_u32(ch->remote_id);
                    (void)send_packet(cl.span(), st, err_out);
                    ch->open = false;
                    return true;
                }
                return false; // Shell channel closed
            }
        }
        return true;
    }
    case Msg::ChannelRequest: {
        uint32_t lid = 0;
        std::string req_type;
        bool want_reply = false;
        if (rd.read_u32(lid) && rd.read_string(req_type) && rd.read_bool(want_reply) && want_reply) {
            if (ChannelState* ch = channel_for_id(lid)) {
                WireWriter r(8);
                r.write_byte(Msg::ChannelFailure);
                r.write_u32(ch->remote_id);
                (void)send_packet(r.span(), st, err_out);
            }
        }
        return true;
    }
    default:
        return true;
    }
}

bool SshTransport::poll_channel(
    int timeout_ms,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::stop_token st,
    std::string& err_out,
    const std::function<void(std::span<const uint8_t>)>& on_sftp_data) {
    if (shell_ch_.closed || shell_ch_.eof) return false;
    if (!maybe_rekey(st, err_out)) return false;

    if (deferred_rx_packets_.empty()) {
        const int ready = wait_readable(timeout_ms, st);
        if (ready < 0) {
            if (!st.stop_requested()) err_out = "Socket error.";
            return false;
        }
        if (ready == 0) {
            return true; // Idle timeout, still alive
        }
    }

    // Drain up to 64 packets per poll iteration for burst throughput.
    // Using recv_one_packet_filtered guarantees that idle transport packets (IGNORE / DEBUG /
    // PING / GLOBAL_REQUEST / KEXINIT) never block waiting for a follow-up packet on an idle socket!
    for (int i = 0; i < 64 && !st.stop_requested() && !shell_ch_.closed; ++i) {
        if (i > 0 && deferred_rx_packets_.empty() && wait_readable(0, st) <= 0) break;
        std::vector<uint8_t> pkt;
        const auto res = recv_one_packet_filtered(pkt, 5000, st, err_out);
        if (res == RecvPacketResult::Error) {
            return false;
        }
        if (res == RecvPacketResult::HandledTransport) {
            continue;
        }
        if (!handle_channel_packet(pkt, &on_shell_data, on_sftp_data ? &on_sftp_data : nullptr, st, err_out)) {
            return false;
        }
    }
    return !shell_ch_.closed && !shell_ch_.eof;
}

} // namespace zt::ssh
