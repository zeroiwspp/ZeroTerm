#include "ssh/sftp_client.hpp"
#include "core/utf8.hpp"
#include "ssh/ssh_wire.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>

namespace zt::ssh {

namespace {

bool is_windows_reserved_stem(std::string_view stem) noexcept {
    // Reject CON, PRN, AUX, NUL, COM1..COM9, LPT1..LPT9 (case-insensitive)
    if (stem.size() < 3 || stem.size() > 4) return false;
    char up[4]{};
    for (size_t i = 0; i < stem.size(); ++i) {
        up[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(stem[i])));
    }
    const std::string_view u(up, stem.size());
    if (u == "CON" || u == "PRN" || u == "AUX" || u == "NUL") return true;
    if (u.size() == 4 && (u.starts_with("COM") || u.starts_with("LPT")) &&
        u[3] >= '1' && u[3] <= '9') {
        return true;
    }
    return false;
}

bool parse_status_packet(std::span<const uint8_t> pkt, uint32_t& id_out, uint32_t& code_out, std::string& msg_out) {
    if (pkt.empty() || pkt[0] != SftpMsg::Status) return false;
    WireReader rd(pkt.subspan(1));
    if (!rd.read_u32(id_out) || !rd.read_u32(code_out)) return false;
    msg_out.clear();
    if (rd.remaining() >= 4) {
        (void)rd.read_string(msg_out); // SFTP v3 optional error message
    }
    return true;
}

bool ascii_iless(std::string_view a, std::string_view b) noexcept {
    const size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; ++i) {
        const unsigned char ca = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(a[i])));
        const unsigned char cb = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(b[i])));
        if (ca != cb) return ca < cb;
    }
    return a.size() < b.size();
}

} // namespace

// ---- SftpAttrs & helpers ----

std::string SftpAttrs::format_owner() const {
    if (!has_uidgid()) return "—";
    return std::to_string(uid) + ":" + std::to_string(gid);
}

namespace {

bool is_valid_ssh_username(std::string_view u) noexcept {
    if (u.empty() || u.size() > 64 || u.front() == '-') return false;
    for (unsigned char c : u) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

std::string short_host_lower(std::string_view h) {
    // Only strip domain suffix for DNS hostnames (containing a letter), never numeric IPv4/IPv6 literals!
    const bool has_alpha = std::any_of(h.begin(), h.end(), [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    });
    if (has_alpha) {
        const size_t dot = h.find('.');
        if (dot != std::string_view::npos) h = h.substr(0, dot);
    }
    std::string s(h);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

bool same_short_host(std::string_view a, std::string_view b) {
    return !a.empty() && !b.empty() && short_host_lower(a) == short_host_lower(b);
}

bool contains_icase(std::string_view hay, std::string_view needle) noexcept {
    if (needle.empty()) return true;
    if (needle.size() > hay.size()) return false;
    for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        bool ok = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            if (std::tolower(static_cast<unsigned char>(hay[i + j])) !=
                std::tolower(static_cast<unsigned char>(needle[j]))) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

} // namespace

bool sftp_parse_jump_target(std::string_view spec, SftpJumpTarget& out) {
    out = {};
    // Trim ASCII whitespace
    while (!spec.empty() && (spec.front() == ' ' || spec.front() == '\t')) spec.remove_prefix(1);
    while (!spec.empty() && (spec.back() == ' ' || spec.back() == '\t' || spec.back() == '\r' || spec.back() == '\n')) spec.remove_suffix(1);
    if (spec.empty() || spec.size() > 384) return false;

    // Direct-host sudo syntax: "sudo:<user>"
    if (spec.size() > 5 &&
        std::tolower(static_cast<unsigned char>(spec[0])) == 's' &&
        std::tolower(static_cast<unsigned char>(spec[1])) == 'u' &&
        std::tolower(static_cast<unsigned char>(spec[2])) == 'd' &&
        std::tolower(static_cast<unsigned char>(spec[3])) == 'o' &&
        spec[4] == ':') {
        const std::string_view su = spec.substr(5);
        if (!is_valid_ssh_username(su)) return false;
        out.sudo_user.assign(su);
        return true;
    }

    // Optional explicit jumped sudo suffix: "[user@]host[:port]!<sudo_user>"
    std::string_view sudo_sv;
    const size_t bang = spec.find('!');
    if (bang != std::string_view::npos) {
        if (spec.find('!', bang + 1) != std::string_view::npos) return false;
        sudo_sv = spec.substr(bang + 1);
        spec = spec.substr(0, bang);
        if (!is_valid_ssh_username(sudo_sv) || spec.empty()) return false;
    }

    std::string_view user_sv;
    std::string_view hostport_sv = spec;
    const size_t at = spec.find('@');
    if (at != std::string_view::npos) {
        if (spec.find('@', at + 1) != std::string_view::npos) return false;
        user_sv = spec.substr(0, at);
        hostport_sv = spec.substr(at + 1);
        if (!is_valid_ssh_username(user_sv)) return false;
    }

    if (hostport_sv.empty()) return false;
    std::string_view host_sv = hostport_sv;
    uint16_t port = 0;

    if (hostport_sv.front() == '[') {
        const size_t rb = hostport_sv.find(']');
        if (rb == std::string_view::npos || rb <= 1) return false;
        host_sv = hostport_sv.substr(1, rb - 1);
        const std::string_view rest = hostport_sv.substr(rb + 1);
        if (!rest.empty()) {
            if (rest.front() != ':' || rest.size() <= 1 || rest.size() > 6) return false;
            int pval = 0;
            for (size_t i = 1; i < rest.size(); ++i) {
                if (rest[i] < '0' || rest[i] > '9') return false;
                pval = pval * 10 + (rest[i] - '0');
            }
            if (pval < 1 || pval > 65535) return false;
            port = static_cast<uint16_t>(pval);
        }
    } else {
        const size_t colon = hostport_sv.rfind(':');
        // Treat single ':' as host:port (multiple ':' means bare IPv6 literal)
        if (colon != std::string_view::npos && hostport_sv.find(':') == colon) {
            host_sv = hostport_sv.substr(0, colon);
            const std::string_view psv = hostport_sv.substr(colon + 1);
            if (psv.empty() || psv.size() > 5) return false;
            int pval = 0;
            for (char c : psv) {
                if (c < '0' || c > '9') return false;
                pval = pval * 10 + (c - '0');
            }
            if (pval < 1 || pval > 65535) return false;
            port = static_cast<uint16_t>(pval);
        }
    }

    if (host_sv.empty() || host_sv.size() > 253 || host_sv.front() == '-') return false;
    for (unsigned char c : host_sv) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':';
        if (!ok) return false;
    }

    out.user.assign(user_sv);
    out.host.assign(host_sv);
    out.port = port;
    out.sudo_user.assign(sudo_sv);
    return true;
}

std::string sftp_format_jump_target(const SftpJumpTarget& t) {
    if (t.host.empty() && !t.sudo_user.empty()) {
        return "sudo:" + t.sudo_user;
    }
    std::string s;
    if (!t.user.empty()) s += t.user + "@";
    if (t.host.find(':') != std::string::npos && t.port != 0) {
        s += "[" + t.host + "]:" + std::to_string(t.port);
    } else {
        s += t.host;
        if (t.port != 0 && t.port != 22) s += ":" + std::to_string(t.port);
    }
    if (!t.sudo_user.empty()) s += "!" + t.sudo_user;
    return s;
}

std::string sftp_build_sudo_exec_cmd(std::string_view sudo_user) {
    if (!is_valid_ssh_username(sudo_user)) return {};
    // Strictly shell-neutral (no '$' or backticks or single quotes) so it runs cleanly under
    // any remote login shell (sh/bash/zsh/ksh/csh/tcsh/fish) AND can be single-quoted over nested ssh.
    // Uses non-interactive `sudo -n -u <user> -H` (strictly enforced by /etc/sudoers, never hangs)
    // and passes `-d %d` to OpenSSH sftp-server so it chdirs straight into <user>'s home directory.
    static constexpr std::array<const char*, 5> kSftpServerPaths = {
        "/usr/libexec/openssh/sftp-server",
        "/usr/lib/openssh/sftp-server",
        "/usr/lib/ssh/sftp-server",
        "/usr/libexec/sftp-server",
        "/usr/lib/sftp-server",
    };
    const std::string su(sudo_user);
    std::string cmd = "exec /bin/sh -c \"cd /; ";
    for (size_t i = 0; i < kSftpServerPaths.size(); ++i) {
        cmd += (i == 0 ? "if" : "elif");
        cmd += " [ -x ";
        cmd += kSftpServerPaths[i];
        cmd += " ]; then exec sudo -n -u ";
        cmd += su;
        cmd += " -H -- ";
        cmd += kSftpServerPaths[i];
        cmd += " -d %d; ";
    }
    cmd += "else echo sftp-server not found >&2; exit 127; fi\"";
    return cmd;
}

std::optional<std::string> sftp_detect_target_from_title(
    std::string_view title,
    std::string_view current_host,
    std::string_view current_user) {
    // Parse standard shell OSC titles like "user@host: /path", "user@host:~", or "user@host"
    const size_t at = title.find('@');
    if (at == std::string_view::npos || at == 0) return std::nullopt;

    // Walk backward from '@' to start of username token
    size_t ustart = at;
    while (ustart > 0) {
        const unsigned char c = static_cast<unsigned char>(title[ustart - 1]);
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) break;
        --ustart;
    }
    // Walk forward from '@' to end of hostname token (stops at ':', ' ', '/', '~', etc.)
    size_t hend = at + 1;
    while (hend < title.size()) {
        const unsigned char c = static_cast<unsigned char>(title[hend]);
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) break;
        ++hend;
    }
    if (ustart == at || hend <= at + 1) return std::nullopt;

    const std::string_view cand_sv = title.substr(ustart, hend - ustart);
    SftpJumpTarget parsed;
    if (!sftp_parse_jump_target(cand_sv, parsed)) return std::nullopt;

    if (same_short_host(parsed.host, current_host)) {
        // Same host as the direct profile: only surface a switch banner if the user changed (e.g. sudo -u uc4 -i)
        if (current_user.empty() || parsed.user == current_user) {
            return std::nullopt;
        }
    }
    return sftp_format_jump_target(parsed);
}

bool sftp_parse_longname_owner(
    std::string_view longname,
    std::string& owner_out,
    std::string& group_out) {
    owner_out.clear();
    group_out.clear();
    if (longname.size() < 14) return false;

    auto next_tok = [&](size_t& pos) -> std::string_view {
        while (pos < longname.size() && (longname[pos] == ' ' || longname[pos] == '\t')) ++pos;
        const size_t start = pos;
        while (pos < longname.size() && longname[pos] != ' ' && longname[pos] != '\t') ++pos;
        return longname.substr(start, pos - start);
    };

    size_t pos = 0;
    const std::string_view mode = next_tok(pos);
    const std::string_view links = next_tok(pos);
    const std::string_view user = next_tok(pos);
    const std::string_view grp = next_tok(pos);

    // Validate POSIX ls -l prefix: mode (e.g. drwxr-xr-x) + numeric link count
    if (mode.size() < 10) return false;
    const char ft = mode[0];
    if (ft != '-' && ft != 'd' && ft != 'l' && ft != 'c' && ft != 'b' && ft != 'p' && ft != 's') {
        return false;
    }
    if (links.empty() || !std::all_of(links.begin(), links.end(), [](unsigned char c) { return c >= '0' && c <= '9'; })) {
        return false;
    }
    auto valid_id_tok = [](std::string_view t) noexcept {
        if (t.empty() || t.size() > 64) return false;
        for (unsigned char c : t) {
            if (c < 0x21 || c == 0x7F) return false;
        }
        return true;
    };
    if (!valid_id_tok(user) || !valid_id_tok(grp)) return false;

    owner_out.assign(user);
    group_out.assign(grp);
    return true;
}

std::string SftpEntry::display_owner() const {
    if (!owner_name.empty() && !group_name.empty()) {
        return owner_name + ":" + group_name;
    }
    return attrs.format_owner();
}

std::string SftpAttrs::format_permissions() const {
    if (!has_perms()) return "---------";
    const uint32_t m = permissions;
    std::string s(10, '-');
    const uint32_t ft = m & 0170000u;
    if (ft == 0040000u) s[0] = 'd';
    else if (ft == 0120000u) s[0] = 'l';
    else if (ft == 0020000u) s[0] = 'c';
    else if (ft == 0060000u) s[0] = 'b';
    else if (ft == 0010000u) s[0] = 'p';
    else if (ft == 0140000u) s[0] = 's';

    constexpr uint32_t bits[9] = {0400, 0200, 0100, 0040, 0020, 0010, 0004, 0002, 0001};
    constexpr char chars[9] = {'r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'};
    for (int i = 0; i < 9; ++i) {
        if ((m & bits[i]) != 0) s[static_cast<size_t>(i + 1)] = chars[i];
    }
    return s;
}

bool sftp_is_safe_entry_name(std::string_view name) noexcept {
    if (name.empty() || name == "." || name == "..") return false;
    if (name.size() > 1024) return false;
    for (unsigned char c : name) {
        if (c == '/' || c == '\\' || c == '\0' || c < 0x20 || c == 0x7F) return false;
    }
    return true;
}

std::string sftp_sanitize_windows_filename(std::string_view name) {
    std::string out;
    out.reserve(name.size() + 4);
    for (unsigned char c : name) {
        if (c < 0x20 || c == 0x7F || c == '<' || c == '>' || c == ':' ||
            c == '"' || c == '/' || c == '\\' || c == '|' || c == '?' || c == '*') {
            out.push_back('_');
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    // Strip trailing dots and spaces (Windows silently removes them)
    while (!out.empty() && (out.back() == '.' || out.back() == ' ')) {
        out.pop_back();
    }
    // Strip leading dots if it would collapse to "." or ".."
    if (out.empty() || out == "." || out == "..") {
        return "downloaded_file";
    }
    // Neutralize Windows reserved device names (e.g. CON, NUL, COM1.txt)
    const size_t dot = out.find('.');
    const std::string_view stem = (dot == std::string::npos) ? std::string_view(out) : std::string_view(out).substr(0, dot);
    if (is_windows_reserved_stem(stem)) {
        out.insert(out.begin(), '_');
    }
    if (out.size() > 200) {
        out.resize(200);
    }
    return out;
}

std::string sftp_join_remote_path(std::string_view dir, std::string_view name) {
    if (dir.empty()) return std::string(name);
    if (name.empty()) return std::string(dir);
    if (name.front() == '/') return std::string(name);
    std::string out(dir);
    while (out.size() > 1 && out.back() == '/') out.pop_back();
    if (out.back() != '/') out.push_back('/');
    out.append(name);
    return out;
}

std::string sftp_parent_remote_path(std::string_view path) {
    if (path.empty() || path == "/") return "/";
    while (path.size() > 1 && path.back() == '/') path.remove_suffix(1);
    const size_t slash = path.rfind('/');
    if (slash == std::string_view::npos) return ".";
    if (slash == 0) return "/";
    return std::string(path.substr(0, slash));
}

std::string sftp_format_size(uint64_t bytes) {
    char buf[32]{};
    if (bytes < 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    } else if (bytes < 1024ULL * 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(bytes) / 1024.0);
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    } else {
        std::snprintf(buf, sizeof(buf), "%.2f GB", static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
    }
    return buf;
}

std::string sftp_format_mtime(uint32_t epoch_sec) {
    if (epoch_sec == 0) return "—";
    const time_t t = static_cast<time_t>(epoch_sec);
    tm local_tm{};
    if (localtime_s(&local_tm, &t) != 0) return "—";
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d",
                  local_tm.tm_year + 1900, local_tm.tm_mon + 1, local_tm.tm_mday,
                  local_tm.tm_hour, local_tm.tm_min);
    return buf;
}

std::string sftp_status_description(uint32_t code, std::string_view server_msg) {
    if (!server_msg.empty()) return std::string(server_msg);
    switch (code) {
    case SftpStatus::Ok:               return "OK";
    case SftpStatus::Eof:              return "End of file";
    case SftpStatus::NoSuchFile:       return "No such file or directory";
    case SftpStatus::PermissionDenied: return "Permission denied";
    case SftpStatus::Failure:          return "Operation failed";
    case SftpStatus::BadMessage:       return "Bad SFTP message";
    case SftpStatus::NoConnection:     return "No connection";
    case SftpStatus::ConnectionLost:   return "Connection lost";
    case SftpStatus::OpUnsupported:    return "Operation unsupported";
    default:                           return "SFTP error " + std::to_string(code);
    }
}

// ---- SftpPacketStream ----

void SftpPacketStream::push(std::span<const uint8_t> bytes) {
    if (bytes.empty()) return;
    buf_.insert(buf_.end(), bytes.begin(), bytes.end());
}

SftpPacketStream::PopResult SftpPacketStream::pop(std::vector<uint8_t>& packet_out, std::string& err_out) {
    if (buf_.size() < 4) return PopResult::NeedMore;
    const uint32_t len =
        (static_cast<uint32_t>(buf_[0]) << 24) |
        (static_cast<uint32_t>(buf_[1]) << 16) |
        (static_cast<uint32_t>(buf_[2]) << 8) |
        static_cast<uint32_t>(buf_[3]);
    if (len == 0 || len > kMaxPacketBytes) {
        err_out = "Invalid SFTP packet length (" + std::to_string(len) + " bytes).";
        buf_.clear();
        return PopResult::ProtocolError;
    }
    if (buf_.size() < 4u + len) return PopResult::NeedMore;

    packet_out.assign(buf_.begin() + 4, buf_.begin() + 4 + static_cast<ptrdiff_t>(len));
    buf_.erase(buf_.begin(), buf_.begin() + 4 + static_cast<ptrdiff_t>(len));
    return PopResult::PacketReady;
}

std::vector<uint8_t> SftpPacketStream::frame(std::span<const uint8_t> payload) {
    WireWriter w(payload.size() + 4);
    w.write_u32(static_cast<uint32_t>(payload.size()));
    w.write_raw(payload);
    return w.data();
}

bool SftpPacketStream::parse_attrs(WireReader& rd, SftpAttrs& out) {
    out = {};
    if (!rd.read_u32(out.flags)) return false;
    if ((out.flags & SftpAttrFlag::Size) != 0) {
        if (!rd.read_u64(out.size)) return false;
    }
    if ((out.flags & SftpAttrFlag::UidGid) != 0) {
        if (!rd.read_u32(out.uid) || !rd.read_u32(out.gid)) return false;
    }
    if ((out.flags & SftpAttrFlag::Permissions) != 0) {
        if (!rd.read_u32(out.permissions)) return false;
    }
    if ((out.flags & SftpAttrFlag::AcModTime) != 0) {
        if (!rd.read_u32(out.atime) || !rd.read_u32(out.mtime)) return false;
    }
    if ((out.flags & SftpAttrFlag::Extended) != 0) {
        uint32_t ext_count = 0;
        if (!rd.read_u32(ext_count) || ext_count > 64) return false;
        for (uint32_t i = 0; i < ext_count; ++i) {
            std::span<const uint8_t> k, v;
            if (!rd.read_bytes(k) || !rd.read_bytes(v)) return false;
        }
    }
    return true;
}

// ---- SftpClient ----

bool SftpClient::send_sftp_packet(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::span<const uint8_t> payload,
    std::stop_token st,
    std::string& err_out) {
    auto framed = SftpPacketStream::frame(payload);
    auto on_sftp = [this](std::span<const uint8_t> rx) { stream_.push(rx); };
    return transport.send_sftp_data(framed, on_shell_data, on_sftp, st, err_out);
}

bool SftpClient::recv_sftp_packet(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::vector<uint8_t>& pkt_out,
    int timeout_ms,
    std::stop_token st,
    std::string& err_out,
    const std::atomic<bool>* cancel_flag) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(100, timeout_ms));
    auto on_sftp = [this](std::span<const uint8_t> rx) { stream_.push(rx); };

    while (!st.stop_requested()) {
        if (cancel_flag && cancel_flag->load(std::memory_order_acquire)) {
            err_out = "Transfer cancelled.";
            return false;
        }
        const auto pop_res = stream_.pop(pkt_out, err_out);
        if (pop_res == SftpPacketStream::PopResult::PacketReady) {
            return true;
        }
        if (pop_res == SftpPacketStream::PopResult::ProtocolError) {
            ready_ = false;
            return false;
        }
        if (!transport.sftp_open()) {
            ready_ = false;
            err_out = "SFTP channel closed by remote host.";
            if (!transport.sftp_last_stderr().empty()) {
                std::string detail = transport.sftp_last_stderr();
                // Trim newlines/CRs into a clean single-line diagnostic
                for (char& ch : detail) {
                    if (ch == '\r' || ch == '\n') ch = ' ';
                }
                while (!detail.empty() && detail.back() == ' ') detail.pop_back();
                if (!detail.empty()) err_out += " (" + detail + ")";
            }
            return false;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            err_out = "SFTP request timed out.";
            return false;
        }
        const int wait = std::clamp(
            static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()),
            1, 40);
        if (!transport.poll_channel(wait, on_shell_data, st, err_out, on_sftp)) {
            ready_ = false;
            return false;
        }
    }
    err_out = "Cancelled.";
    return false;
}

bool SftpClient::expect_status_ok(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    uint32_t expected_id,
    std::stop_token st,
    std::string& err_out,
    int timeout_ms,
    const std::atomic<bool>* cancel_flag) {
    std::vector<uint8_t> pkt;
    if (!recv_sftp_packet(transport, on_shell_data, pkt, timeout_ms, st, err_out, cancel_flag)) return false;
    uint32_t id = 0, code = 0;
    std::string msg;
    if (!parse_status_packet(pkt, id, code, msg) || id != expected_id) {
        err_out = "Unexpected SFTP response packet.";
        return false;
    }
    if (code != SftpStatus::Ok) {
        err_out = sftp_status_description(code, msg);
        return false;
    }
    return true;
}

void SftpClient::close_remote_handle(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::span<const uint8_t> handle,
    std::stop_token st) noexcept {
    if (handle.empty() || !transport.sftp_open()) return;
    try {
        const uint32_t id = next_id();
        WireWriter w(handle.size() + 16);
        w.write_byte(SftpMsg::Close);
        w.write_u32(id);
        w.write_bytes(handle);
        std::string ignored;
        if (send_sftp_packet(transport, on_shell_data, w.span(), st, ignored)) {
            std::vector<uint8_t> pkt;
            (void)recv_sftp_packet(transport, on_shell_data, pkt, 3000, st, ignored);
        }
    } catch (...) {
    }
}

bool SftpClient::try_open_and_handshake(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view exec_cmd,
    bool request_agent_forward,
    std::stop_token st,
    std::string& err_out) {
    reset();
    if (!transport.open_sftp_channel(on_shell_data, st, err_out, exec_cmd, request_agent_forward)) {
        return false;
    }

    // SSH_FXP_INIT (version 3)
    WireWriter w(8);
    w.write_byte(SftpMsg::Init);
    w.write_u32(3);
    if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) {
        transport.close_sftp_channel();
        return false;
    }

    std::vector<uint8_t> pkt;
    if (!recv_sftp_packet(transport, on_shell_data, pkt, 15000, st, err_out)) {
        transport.close_sftp_channel();
        return false;
    }
    if (pkt.size() < 5 || pkt[0] != SftpMsg::Version) {
        err_out = "Remote SFTP server did not send SSH_FXP_VERSION.";
        transport.close_sftp_channel();
        return false;
    }
    WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
    if (!rd.read_u32(server_version_) || server_version_ < 3) {
        err_out = "Unsupported SFTP server version (" + std::to_string(server_version_) + ").";
        transport.close_sftp_channel();
        return false;
    }

    ready_ = true;
    return true;
}

bool SftpClient::init(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::stop_token st,
    std::string& err_out) {
    if (ready_ && transport.sftp_open()) return true;
    used_sudo_ = false;

    if (jump_target_.empty()) {
        return try_open_and_handshake(transport, on_shell_data, {}, false, st, err_out);
    }

    SftpJumpTarget parsed;
    if (!sftp_parse_jump_target(jump_target_, parsed)) {
        err_out = "Invalid SFTP jump target: " + jump_target_;
        return false;
    }

    auto best_ssh_user_for = [&](std::string_view host) -> std::string {
        if (same_short_host(host, last_ssh_host_) && !last_ssh_user_.empty()) {
            return last_ssh_user_;
        }
        return direct_user_;
    };

    auto build_ssh_sudo_cmd = [&](std::string_view login_user, std::string_view host, uint16_t port,
                                  std::string_view sudo_user) -> std::string {
        const std::string sudo_cmd = sftp_build_sudo_exec_cmd(sudo_user);
        if (sudo_cmd.empty()) return {};
        std::string cmd = "ssh -o BatchMode=yes -o ConnectTimeout=10";
        if (port != 0) cmd += " -p " + std::to_string(port);
        cmd += " -- ";
        if (!login_user.empty()) {
            cmd.append(login_user);
            cmd.push_back('@');
        }
        cmd.append(host);
        cmd += " '";
        cmd += sudo_cmd;
        cmd.push_back('\'');
        return cmd;
    };

    // Case 1: Explicit direct-host sudo ("sudo:<user>")
    if (parsed.host.empty() && !parsed.sudo_user.empty()) {
        const std::string sudo_cmd = sftp_build_sudo_exec_cmd(parsed.sudo_user);
        if (sudo_cmd.empty()) {
            err_out = "Invalid sudo target user.";
            return false;
        }
        if (try_open_and_handshake(transport, on_shell_data, sudo_cmd, false, st, err_out)) {
            used_sudo_ = true;
            return true;
        }
        return false;
    }

    // Case 2: Same host as direct bastion, different user (e.g. `sudo -u uc4 -i` on the bastion itself)
    if (parsed.sudo_user.empty() &&
        same_short_host(parsed.host, direct_host_) &&
        !parsed.user.empty() && !direct_user_.empty() &&
        parsed.user != direct_user_) {
        const std::string sudo_cmd = sftp_build_sudo_exec_cmd(parsed.user);
        if (try_open_and_handshake(transport, on_shell_data, sudo_cmd, false, st, err_out)) {
            used_sudo_ = true;
            return true;
        }
        return false;
    }

    // Case 3: Explicit jumped sudo ("[user@]host[:port]!<sudo_user>")
    if (!parsed.sudo_user.empty()) {
        const std::string ssh_user = !parsed.user.empty() ? parsed.user : best_ssh_user_for(parsed.host);
        const std::string cmd = build_ssh_sudo_cmd(ssh_user, parsed.host, parsed.port, parsed.sudo_user);
        if (cmd.empty()) {
            err_out = "Invalid sudo target user.";
            return false;
        }
        if (try_open_and_handshake(transport, on_shell_data, cmd, true, st, err_out)) {
            used_sudo_ = true;
            return true;
        }
        return false;
    }

    // Case 4: Standard jumped host ("[user@]host[:port]").
    // Strictly allowlisted OpenSSH command: uses bastion's ~/.ssh/config, known_hosts, and forwarded agent.
    // "-s" precedes "--" so target can never inject ssh flags; BatchMode=yes prevents TTY prompt hangs.
    std::string jump_cmd = "ssh -o BatchMode=yes -o ConnectTimeout=10";
    if (parsed.port != 0) jump_cmd += " -p " + std::to_string(parsed.port);
    jump_cmd += " -s -- ";
    if (!parsed.user.empty()) jump_cmd += parsed.user + "@";
    jump_cmd += parsed.host + " sftp";

    if (try_open_and_handshake(transport, on_shell_data, jump_cmd, true, st, err_out)) {
        used_sudo_ = false;
        last_ssh_host_ = parsed.host;
        last_ssh_user_ = !parsed.user.empty() ? parsed.user : direct_user_;
        return true;
    }

    // Automatic RFC/sudoers-compliant fallback: if direct SSH login as `parsed.user` was denied
    // (common for service accounts reached via `sudo -u <user> -i`), retry SSH as our login user
    // and launch `sftp-server` via non-interactive `sudo -n -u <parsed.user>`!
    const bool auth_denied = contains_icase(err_out, "permission denied") ||
                             contains_icase(err_out, "authentication failed");
    if (auth_denied && !parsed.user.empty()) {
        const std::string fallback_user = best_ssh_user_for(parsed.host);
        if (!fallback_user.empty() && fallback_user != parsed.user) {
            const std::string sudo_jump_cmd =
                build_ssh_sudo_cmd(fallback_user, parsed.host, parsed.port, parsed.user);
            std::string sudo_err;
            if (!sudo_jump_cmd.empty() &&
                try_open_and_handshake(transport, on_shell_data, sudo_jump_cmd, true, st, sudo_err)) {
                used_sudo_ = true;
                last_ssh_host_ = parsed.host;
                last_ssh_user_ = fallback_user;
                err_out.clear();
                return true;
            }
            if (!sudo_err.empty()) {
                std::string detail = transport.sftp_last_stderr();
                for (char& ch : detail) {
                    if (ch == '\r' || ch == '\n') ch = ' ';
                }
                while (!detail.empty() && detail.back() == ' ') detail.pop_back();
                err_out = "SSH as " + parsed.user + " denied; sudo -n -u " + parsed.user + " failed" +
                          (detail.empty() ? "." : " (" + detail + ")");
            }
        }
    }
    return false;
}

void SftpClient::close(SshTransport& transport) noexcept {
    transport.close_sftp_channel();
    reset();
}

bool SftpClient::realpath(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view path,
    std::string& resolved_out,
    std::stop_token st,
    std::string& err_out) {
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    const uint32_t id = next_id();
    WireWriter w(path.size() + 16);
    w.write_byte(SftpMsg::Realpath);
    w.write_u32(id);
    w.write_string(path.empty() ? "." : path);
    if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) return false;

    std::vector<uint8_t> pkt;
    if (!recv_sftp_packet(transport, on_shell_data, pkt, 15000, st, err_out)) return false;
    if (pkt[0] == SftpMsg::Status) {
        uint32_t rid = 0, code = 0;
        std::string msg;
        (void)parse_status_packet(pkt, rid, code, msg);
        err_out = sftp_status_description(code, msg);
        return false;
    }
    if (pkt[0] != SftpMsg::Name) {
        err_out = "Expected SSH_FXP_NAME for REALPATH.";
        return false;
    }

    WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
    uint32_t rid = 0, count = 0;
    if (!rd.read_u32(rid) || rid != id || !rd.read_u32(count) || count < 1) {
        err_out = "Malformed SSH_FXP_NAME response.";
        return false;
    }
    if (!rd.read_string(resolved_out)) {
        err_out = "Malformed resolved path.";
        return false;
    }
    if (resolved_out.empty()) resolved_out = "/";
    return true;
}

bool SftpClient::stat_path(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view path,
    bool follow_symlinks,
    SftpAttrs& attrs_out,
    std::stop_token st,
    std::string& err_out) {
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    const uint32_t id = next_id();
    WireWriter w(path.size() + 16);
    w.write_byte(follow_symlinks ? SftpMsg::Stat : SftpMsg::Lstat);
    w.write_u32(id);
    w.write_string(path);
    if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) return false;

    std::vector<uint8_t> pkt;
    if (!recv_sftp_packet(transport, on_shell_data, pkt, 15000, st, err_out)) return false;
    if (pkt[0] == SftpMsg::Status) {
        uint32_t rid = 0, code = 0;
        std::string msg;
        (void)parse_status_packet(pkt, rid, code, msg);
        err_out = sftp_status_description(code, msg);
        return false;
    }
    if (pkt[0] != SftpMsg::Attrs) {
        err_out = "Expected SSH_FXP_ATTRS.";
        return false;
    }
    WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
    uint32_t rid = 0;
    if (!rd.read_u32(rid) || rid != id || !SftpPacketStream::parse_attrs(rd, attrs_out)) {
        err_out = "Malformed SSH_FXP_ATTRS.";
        return false;
    }
    return true;
}

bool SftpClient::list_dir(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view path,
    std::vector<SftpEntry>& entries_out,
    std::stop_token st,
    std::string& err_out) {
    entries_out.clear();
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    // 1. SSH_FXP_OPENDIR
    std::vector<uint8_t> handle;
    {
        const uint32_t id = next_id();
        WireWriter w(path.size() + 16);
        w.write_byte(SftpMsg::Opendir);
        w.write_u32(id);
        w.write_string(path);
        if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) return false;

        std::vector<uint8_t> pkt;
        if (!recv_sftp_packet(transport, on_shell_data, pkt, 15000, st, err_out)) return false;
        if (pkt[0] == SftpMsg::Status) {
            uint32_t rid = 0, code = 0;
            std::string msg;
            (void)parse_status_packet(pkt, rid, code, msg);
            err_out = sftp_status_description(code, msg);
            return false;
        }
        if (pkt[0] != SftpMsg::Handle) {
            err_out = "Expected SSH_FXP_HANDLE for OPENDIR.";
            return false;
        }
        WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
        uint32_t rid = 0;
        std::span<const uint8_t> h;
        if (!rd.read_u32(rid) || rid != id || !rd.read_bytes(h) || h.empty() || h.size() > kMaxHandleBytes) {
            err_out = "Invalid SFTP directory handle.";
            return false;
        }
        handle.assign(h.begin(), h.end());
    }

    // 2. Loop SSH_FXP_READDIR until SSH_FX_EOF
    bool ok = true;
    while (!st.stop_requested()) {
        const uint32_t id = next_id();
        WireWriter w(handle.size() + 16);
        w.write_byte(SftpMsg::Readdir);
        w.write_u32(id);
        w.write_bytes(handle);
        if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) {
            ok = false;
            break;
        }

        std::vector<uint8_t> pkt;
        if (!recv_sftp_packet(transport, on_shell_data, pkt, 15000, st, err_out)) {
            ok = false;
            break;
        }
        if (pkt[0] == SftpMsg::Status) {
            uint32_t rid = 0, code = 0;
            std::string msg;
            (void)parse_status_packet(pkt, rid, code, msg);
            if (code == SftpStatus::Eof) break;
            err_out = sftp_status_description(code, msg);
            ok = false;
            break;
        }
        if (pkt[0] != SftpMsg::Name) {
            err_out = "Unexpected SFTP response during READDIR.";
            ok = false;
            break;
        }

        WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
        uint32_t rid = 0, count = 0;
        if (!rd.read_u32(rid) || rid != id || !rd.read_u32(count)) {
            err_out = "Malformed SSH_FXP_NAME during READDIR.";
            ok = false;
            break;
        }
        for (uint32_t i = 0; i < count; ++i) {
            SftpEntry e;
            if (!rd.read_string(e.name) || !rd.read_string(e.longname) ||
                !SftpPacketStream::parse_attrs(rd, e.attrs)) {
                err_out = "Malformed directory entry in SSH_FXP_NAME.";
                ok = false;
                break;
            }
            if (!sftp_is_safe_entry_name(e.name)) continue; // Ignore ".", "..", traversal/control names
            e.is_dir = e.attrs.is_dir();
            e.is_symlink = e.attrs.is_symlink();
            if (!e.is_dir && !e.is_symlink && !e.longname.empty()) {
                if (e.longname[0] == 'd') e.is_dir = true;
                else if (e.longname[0] == 'l') e.is_symlink = true;
            }
            (void)sftp_parse_longname_owner(e.longname, e.owner_name, e.group_name);
            if (entries_out.size() < kMaxDirEntries) {
                entries_out.push_back(std::move(e));
            }
        }
        if (!ok || entries_out.size() >= kMaxDirEntries) break;
    }

    // 3. Always close remote directory handle
    close_remote_handle(transport, on_shell_data, handle, st);
    if (!ok) return false;

    // 4. Resolve symlink targets (bounded to first 48 symlinks to keep huge dirs instant)
    size_t symlinks_probed = 0;
    for (auto& e : entries_out) {
        if (!e.is_symlink || symlinks_probed >= 48) continue;
        ++symlinks_probed;
        SftpAttrs target_attrs{};
        std::string ignored;
        if (stat_path(transport, on_shell_data, sftp_join_remote_path(path, e.name), true, target_attrs, st, ignored)) {
            e.symlink_to_dir = target_attrs.is_dir();
            if (!e.symlink_to_dir && target_attrs.has_size()) {
                e.attrs.size = target_attrs.size;
                e.attrs.flags |= SftpAttrFlag::Size;
            }
        }
    }

    // 5. Sort directories first, then files (case-insensitive alphabetical)
    std::sort(entries_out.begin(), entries_out.end(), [](const SftpEntry& a, const SftpEntry& b) {
        if (a.navigable() != b.navigable()) return a.navigable();
        return ascii_iless(a.name, b.name);
    });
    return true;
}

bool SftpClient::mkdir(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view path,
    std::stop_token st,
    std::string& err_out) {
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    const uint32_t id = next_id();
    WireWriter w(path.size() + 24);
    w.write_byte(SftpMsg::Mkdir);
    w.write_u32(id);
    w.write_string(path);
    w.write_u32(SftpAttrFlag::Permissions);
    w.write_u32(0755u);
    if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) return false;
    return expect_status_ok(transport, on_shell_data, id, st, err_out);
}

bool SftpClient::remove_file(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view path,
    std::stop_token st,
    std::string& err_out) {
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    const uint32_t id = next_id();
    WireWriter w(path.size() + 16);
    w.write_byte(SftpMsg::Remove);
    w.write_u32(id);
    w.write_string(path);
    if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) return false;
    return expect_status_ok(transport, on_shell_data, id, st, err_out);
}

bool SftpClient::rmdir(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view path,
    std::stop_token st,
    std::string& err_out) {
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    const uint32_t id = next_id();
    WireWriter w(path.size() + 16);
    w.write_byte(SftpMsg::Rmdir);
    w.write_u32(id);
    w.write_string(path);
    if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) return false;
    return expect_status_ok(transport, on_shell_data, id, st, err_out);
}

bool SftpClient::rename(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view old_path,
    std::string_view new_path,
    std::stop_token st,
    std::string& err_out) {
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    const uint32_t id = next_id();
    WireWriter w(old_path.size() + new_path.size() + 24);
    w.write_byte(SftpMsg::Rename);
    w.write_u32(id);
    w.write_string(old_path);
    w.write_string(new_path);
    if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) return false;
    return expect_status_ok(transport, on_shell_data, id, st, err_out);
}

bool SftpClient::download_file(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view remote_path,
    const std::wstring& local_wpath,
    const SftpProgressFn& on_progress,
    const std::atomic<bool>& cancel_flag,
    std::stop_token st,
    std::string& err_out) {
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    uint64_t total_size = 0;
    {
        SftpAttrs st_attrs{};
        std::string ignored;
        if (stat_path(transport, on_shell_data, remote_path, true, st_attrs, st, ignored)) {
            total_size = st_attrs.size;
        }
    }

    // 1. Open remote file for reading
    std::vector<uint8_t> handle;
    {
        const uint32_t id = next_id();
        WireWriter w(remote_path.size() + 24);
        w.write_byte(SftpMsg::Open);
        w.write_u32(id);
        w.write_string(remote_path);
        w.write_u32(SftpOpenFlag::Read);
        w.write_u32(0); // empty ATTRS
        if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) return false;

        std::vector<uint8_t> pkt;
        if (!recv_sftp_packet(transport, on_shell_data, pkt, 15000, st, err_out)) return false;
        if (pkt[0] == SftpMsg::Status) {
            uint32_t rid = 0, code = 0;
            std::string msg;
            (void)parse_status_packet(pkt, rid, code, msg);
            err_out = sftp_status_description(code, msg);
            return false;
        }
        if (pkt[0] != SftpMsg::Handle) {
            err_out = "Expected SSH_FXP_HANDLE for OPEN.";
            return false;
        }
        WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
        uint32_t rid = 0;
        std::span<const uint8_t> h;
        if (!rd.read_u32(rid) || rid != id || !rd.read_bytes(h) || h.empty() || h.size() > kMaxHandleBytes) {
            err_out = "Invalid SFTP file handle.";
            return false;
        }
        handle.assign(h.begin(), h.end());
    }

    // 2. Open local destination file
    HANDLE hfile = CreateFileW(
        local_wpath.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hfile == INVALID_HANDLE_VALUE) {
        close_remote_handle(transport, on_shell_data, handle, st);
        err_out = "Could not create local file (Win32 error " + std::to_string(GetLastError()) + ").";
        return false;
    }

    // 3. Stream chunks
    uint64_t offset = 0;
    bool ok = true;
    if (on_progress) on_progress(0, total_size);

    while (!st.stop_requested()) {
        if (cancel_flag.load(std::memory_order_acquire)) {
            err_out = "Download cancelled.";
            ok = false;
            break;
        }

        const uint32_t id = next_id();
        WireWriter w(handle.size() + 32);
        w.write_byte(SftpMsg::Read);
        w.write_u32(id);
        w.write_bytes(handle);
        w.write_u64(offset);
        w.write_u32(kTransferChunkBytes);
        if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) {
            ok = false;
            break;
        }

        std::vector<uint8_t> pkt;
        if (!recv_sftp_packet(transport, on_shell_data, pkt, 60000, st, err_out, &cancel_flag)) {
            ok = false;
            break;
        }
        if (pkt[0] == SftpMsg::Status) {
            uint32_t rid = 0, code = 0;
            std::string msg;
            (void)parse_status_packet(pkt, rid, code, msg);
            if (code == SftpStatus::Eof) break;
            err_out = sftp_status_description(code, msg);
            ok = false;
            break;
        }
        if (pkt[0] != SftpMsg::Data) {
            err_out = "Unexpected SFTP packet during READ.";
            ok = false;
            break;
        }

        WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
        uint32_t rid = 0;
        std::span<const uint8_t> data;
        if (!rd.read_u32(rid) || rid != id || !rd.read_bytes(data)) {
            err_out = "Malformed SSH_FXP_DATA packet.";
            ok = false;
            break;
        }
        if (data.empty()) break;

        DWORD written = 0;
        if (!WriteFile(hfile, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) ||
            written != static_cast<DWORD>(data.size())) {
            err_out = "Local disk write error (" + std::to_string(GetLastError()) + ").";
            ok = false;
            break;
        }
        offset += data.size();
        if (on_progress) on_progress(offset, std::max(total_size, offset));
    }

    CloseHandle(hfile);
    close_remote_handle(transport, on_shell_data, handle, st);
    if (!ok) {
        DeleteFileW(local_wpath.c_str()); // Clean up partial file on cancel/failure
    }
    return ok;
}

bool SftpClient::upload_file(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    const std::wstring& local_wpath,
    std::string_view remote_path,
    const SftpProgressFn& on_progress,
    const std::atomic<bool>& cancel_flag,
    std::stop_token st,
    std::string& err_out) {
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    // 1. Open local source file
    HANDLE hfile = CreateFileW(
        local_wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hfile == INVALID_HANDLE_VALUE) {
        err_out = "Could not open local file (Win32 error " + std::to_string(GetLastError()) + ").";
        return false;
    }
    LARGE_INTEGER fsz{};
    uint64_t total_size = 0;
    if (GetFileSizeEx(hfile, &fsz) && fsz.QuadPart > 0) {
        total_size = static_cast<uint64_t>(fsz.QuadPart);
    }

    // 2. Open remote file for writing (CREAT | TRUNC, mode 0644)
    std::vector<uint8_t> handle;
    {
        const uint32_t id = next_id();
        WireWriter w(remote_path.size() + 32);
        w.write_byte(SftpMsg::Open);
        w.write_u32(id);
        w.write_string(remote_path);
        w.write_u32(SftpOpenFlag::Write | SftpOpenFlag::Creat | SftpOpenFlag::Trunc);
        w.write_u32(SftpAttrFlag::Permissions);
        w.write_u32(0644u);
        if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) {
            CloseHandle(hfile);
            return false;
        }

        std::vector<uint8_t> pkt;
        if (!recv_sftp_packet(transport, on_shell_data, pkt, 15000, st, err_out)) {
            CloseHandle(hfile);
            return false;
        }
        if (pkt[0] == SftpMsg::Status) {
            uint32_t rid = 0, code = 0;
            std::string msg;
            (void)parse_status_packet(pkt, rid, code, msg);
            err_out = sftp_status_description(code, msg);
            CloseHandle(hfile);
            return false;
        }
        if (pkt[0] != SftpMsg::Handle) {
            err_out = "Expected SSH_FXP_HANDLE for upload OPEN.";
            CloseHandle(hfile);
            return false;
        }
        WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
        uint32_t rid = 0;
        std::span<const uint8_t> h;
        if (!rd.read_u32(rid) || rid != id || !rd.read_bytes(h) || h.empty() || h.size() > kMaxHandleBytes) {
            err_out = "Invalid SFTP upload handle.";
            CloseHandle(hfile);
            return false;
        }
        handle.assign(h.begin(), h.end());
    }

    // 3. Stream chunks with 4-in-flight RFC pipelining for smooth high-throughput uploads
    constexpr size_t kMaxInFlight = 4;
    struct PendingWrite {
        uint32_t id = 0;
        uint64_t end_offset = 0;
    };
    std::deque<PendingWrite> pending;
    std::vector<uint8_t> io_buf(kTransferChunkBytes);

    uint64_t offset = 0;
    bool eof = false;
    bool ok = true;
    if (on_progress) on_progress(0, total_size);

    while (!st.stop_requested() && (!eof || !pending.empty())) {
        if (cancel_flag.load(std::memory_order_acquire)) {
            err_out = "Upload cancelled.";
            ok = false;
            break;
        }

        while (!eof && pending.size() < kMaxInFlight && !st.stop_requested()) {
            DWORD got = 0;
            if (!ReadFile(hfile, io_buf.data(), static_cast<DWORD>(io_buf.size()), &got, nullptr)) {
                err_out = "Local disk read error (" + std::to_string(GetLastError()) + ").";
                ok = false;
                break;
            }
            if (got == 0) {
                eof = true;
                break;
            }
            const uint32_t id = next_id();
            WireWriter w(handle.size() + got + 32);
            w.write_byte(SftpMsg::Write);
            w.write_u32(id);
            w.write_bytes(handle);
            w.write_u64(offset);
            w.write_bytes(std::span<const uint8_t>(io_buf.data(), got));
            if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) {
                ok = false;
                break;
            }
            offset += got;
            pending.push_back({id, offset});
        }
        if (!ok) break;

        if (!pending.empty()) {
            const PendingWrite expected = pending.front();
            pending.pop_front();
            if (!expect_status_ok(transport, on_shell_data, expected.id, st, err_out, 60000, &cancel_flag)) {
                ok = false;
                break;
            }
            if (on_progress) on_progress(expected.end_offset, std::max(total_size, expected.end_offset));
        }
    }

    CloseHandle(hfile);
    close_remote_handle(transport, on_shell_data, handle, st);
    return ok;
}

// ---- POSIX ustar / PAX .tar builder & recursive folder downloads ----

namespace {

void write_tar_octal(uint8_t* dst, size_t width, uint64_t value) noexcept {
    // Write NUL-terminated zero-padded octal string into `width` bytes (width >= 2).
    if (width < 2) return;
    const size_t digits = width - 1;
    for (size_t i = 0; i < digits; ++i) {
        dst[digits - 1 - i] = static_cast<uint8_t>('0' + (value & 7u));
        value >>= 3;
    }
    dst[digits] = 0;
}

std::array<uint8_t, 512> make_single_ustar_block(
    std::string_view name,
    uint64_t size,
    uint32_t mode,
    uint32_t mtime,
    char typeflag,
    std::string_view uname,
    std::string_view gname) noexcept {
    std::array<uint8_t, 512> blk{};

    const size_t nlen = std::min<size_t>(name.size(), 100);
    std::memcpy(blk.data(), name.data(), nlen);

    write_tar_octal(blk.data() + 100, 8, mode & 07777u);
    write_tar_octal(blk.data() + 108, 8, 0);
    write_tar_octal(blk.data() + 116, 8, 0);
    write_tar_octal(blk.data() + 124, 12, (size <= 077777777777ULL) ? size : 0ULL);
    write_tar_octal(blk.data() + 136, 12, mtime);

    // Checksum field filled with spaces while computing checksum
    std::memset(blk.data() + 148, ' ', 8);
    blk[156] = static_cast<uint8_t>(typeflag);

    // POSIX ustar magic + version
    std::memcpy(blk.data() + 257, "ustar", 6); // includes trailing NUL
    blk[263] = '0';
    blk[264] = '0';

    const size_t ulen = std::min<size_t>(uname.size(), 31);
    if (ulen > 0) std::memcpy(blk.data() + 265, uname.data(), ulen);
    const size_t glen = std::min<size_t>(gname.size(), 31);
    if (glen > 0) std::memcpy(blk.data() + 297, gname.data(), glen);

    write_tar_octal(blk.data() + 329, 8, 0);
    write_tar_octal(blk.data() + 337, 8, 0);

    uint32_t sum = 0;
    for (uint8_t b : blk) sum += b;
    // Standard 6-digit octal checksum + NUL + space
    write_tar_octal(blk.data() + 148, 7, sum);
    blk[155] = ' ';
    return blk;
}

std::string make_pax_record(std::string_view key, std::string_view value) {
    // Format: "<len> <key>=<value>\n" where <len> is total byte length including itself
    const size_t body_len = 1 + key.size() + 1 + value.size() + 1; // ' ' + key + '=' + value + '\n'
    size_t total_len = body_len + 1;
    while (true) {
        const size_t digits = std::to_string(total_len).size();
        const size_t next = digits + body_len;
        if (next == total_len) break;
        total_len = next;
    }
    std::string out = std::to_string(total_len);
    out.push_back(' ');
    out.append(key);
    out.push_back('=');
    out.append(value);
    out.push_back('\n');
    return out;
}

bool write_all_handle(HANDLE hfile, std::span<const uint8_t> data, std::string& err_out) {
    size_t off = 0;
    while (off < data.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - off, 1u << 20));
        DWORD written = 0;
        if (!WriteFile(hfile, data.data() + off, chunk, &written, nullptr) || written == 0) {
            err_out = "Local disk write error (" + std::to_string(GetLastError()) + ").";
            return false;
        }
        off += written;
    }
    return true;
}

bool write_zeros_handle(HANDLE hfile, uint64_t count, std::string& err_out) {
    static constexpr std::array<uint8_t, 4096> kZeros{};
    while (count > 0) {
        const size_t take = static_cast<size_t>(std::min<uint64_t>(count, kZeros.size()));
        if (!write_all_handle(hfile, std::span<const uint8_t>(kZeros.data(), take), err_out)) return false;
        count -= take;
    }
    return true;
}

struct WalkedItem {
    std::string remote_path;
    std::string rel_posix; // relative path with '/' separators (no leading '/')
    bool is_dir = false;
    uint64_t size = 0;
    uint32_t mode = 0644;
    uint32_t mtime = 0;
    std::string owner_name;
    std::string group_name;
};

} // namespace

std::vector<uint8_t> sftp_make_tar_header_blocks(
    std::string_view entry_path,
    uint64_t size,
    uint32_t mode,
    uint32_t mtime,
    bool is_dir,
    std::string_view uname,
    std::string_view gname) {
    std::string clean_path(entry_path);
    while (!clean_path.empty() && clean_path.front() == '/') clean_path.erase(clean_path.begin());
    if (is_dir && !clean_path.empty() && clean_path.back() != '/') clean_path.push_back('/');
    if (clean_path.empty()) clean_path = is_dir ? "dir/" : "file";

    const uint64_t eff_size = is_dir ? 0ULL : size;
    const uint32_t eff_mode = (mode != 0) ? (mode & 07777u) : (is_dir ? 0755u : 0644u);

    std::vector<uint8_t> out;
    const bool need_pax = (clean_path.size() > 100) || (eff_size > 077777777777ULL);
    if (need_pax) {
        std::string pax;
        if (clean_path.size() > 100) pax += make_pax_record("path", clean_path);
        if (eff_size > 077777777777ULL) pax += make_pax_record("size", std::to_string(eff_size));

        std::string pax_name = "PaxHeaders/" + clean_path.substr(0, std::min<size_t>(clean_path.size(), 88));
        const auto pax_hdr = make_single_ustar_block(pax_name, pax.size(), 0644, mtime, 'x', {}, {});
        out.insert(out.end(), pax_hdr.begin(), pax_hdr.end());
        out.insert(out.end(),
                   reinterpret_cast<const uint8_t*>(pax.data()),
                   reinterpret_cast<const uint8_t*>(pax.data()) + pax.size());
        const size_t pad = (512 - (pax.size() % 512)) % 512;
        out.insert(out.end(), pad, 0);
    }

    const std::string fallback_name = clean_path.substr(0, std::min<size_t>(clean_path.size(), 100));
    const auto hdr = make_single_ustar_block(
        fallback_name, eff_size, eff_mode, mtime, is_dir ? '5' : '0', uname, gname);
    out.insert(out.end(), hdr.begin(), hdr.end());
    return out;
}

bool SftpClient::download_dir(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view remote_dir,
    const std::wstring& local_dest_dir,
    const SftpProgressFn& on_progress,
    const std::atomic<bool>& cancel_flag,
    std::stop_token st,
    std::string& err_out,
    size_t* files_downloaded_out) {
    if (files_downloaded_out) *files_downloaded_out = 0;
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    static constexpr int kMaxDepth = 64;
    static constexpr size_t kMaxItems = 100000;

    std::vector<WalkedItem> items;
    uint64_t total_bytes = 0;

    struct PendingDir {
        std::string remote;
        std::string rel;
        int depth = 0;
    };
    std::deque<PendingDir> queue;
    queue.push_back({std::string(remote_dir), {}, 0});

    while (!queue.empty()) {
        if (st.stop_requested() || cancel_flag.load(std::memory_order_acquire)) {
            err_out = "Download cancelled.";
            return false;
        }
        const PendingDir cur = std::move(queue.front());
        queue.pop_front();
        if (cur.depth > kMaxDepth) continue;

        std::vector<SftpEntry> entries;
        if (!list_dir(transport, on_shell_data, cur.remote, entries, st, err_out)) return false;

        for (const auto& e : entries) {
            if (e.is_symlink) continue; // Never follow symlinks (prevents loops & outside-tree traversal)
            if (!sftp_is_safe_entry_name(e.name)) continue;
            if (items.size() >= kMaxItems) {
                err_out = "Folder exceeds maximum downloadable item limit (100,000 items).";
                return false;
            }
            const std::string child_remote = sftp_join_remote_path(cur.remote, e.name);
            const std::string child_rel = cur.rel.empty() ? e.name : (cur.rel + "/" + e.name);

            WalkedItem wi;
            wi.remote_path = child_remote;
            wi.rel_posix = child_rel;
            wi.is_dir = e.is_dir;
            wi.size = e.attrs.has_size() ? e.attrs.size : 0;
            wi.mode = e.attrs.has_perms() ? e.attrs.permissions : (e.is_dir ? 0755u : 0644u);
            wi.mtime = e.attrs.has_mtime() ? e.attrs.mtime : 0;
            items.push_back(std::move(wi));

            if (e.is_dir) {
                queue.push_back({child_remote, child_rel, cur.depth + 1});
            } else {
                total_bytes += e.attrs.has_size() ? e.attrs.size : 0;
            }
        }
    }

    auto make_safe_local_path = [&](std::string_view rel) -> std::filesystem::path {
        std::filesystem::path p(local_dest_dir);
        size_t pos = 0;
        while (pos < rel.size()) {
            const size_t sl = rel.find('/', pos);
            const std::string_view seg = (sl == std::string_view::npos)
                                             ? rel.substr(pos)
                                             : rel.substr(pos, sl - pos);
            if (!seg.empty()) {
                p /= utf8_to_wide(sftp_sanitize_windows_filename(seg));
            }
            if (sl == std::string_view::npos) break;
            pos = sl + 1;
        }
        return p;
    };

    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(local_dest_dir), ec);
    if (ec) {
        err_out = "Could not create local folder: " + ec.message();
        return false;
    }

    uint64_t done_bytes = 0;
    size_t files_done = 0;
    if (on_progress) on_progress(0, total_bytes);

    for (const auto& item : items) {
        if (st.stop_requested() || cancel_flag.load(std::memory_order_acquire)) {
            err_out = "Download cancelled.";
            return false;
        }
        const std::filesystem::path local_path = make_safe_local_path(item.rel_posix);
        if (item.is_dir) {
            std::filesystem::create_directories(local_path, ec);
            if (ec) {
                err_out = "Could not create subfolder: " + ec.message();
                return false;
            }
        } else {
            if (local_path.has_parent_path()) {
                std::filesystem::create_directories(local_path.parent_path(), ec);
            }
            const uint64_t base_done = done_bytes;
            auto file_prog = [&](uint64_t f_done, uint64_t) {
                if (on_progress) {
                    const uint64_t cur_done = base_done + f_done;
                    on_progress(cur_done, std::max(total_bytes, cur_done));
                }
            };
            if (!download_file(transport, on_shell_data, item.remote_path, local_path.wstring(),
                               file_prog, cancel_flag, st, err_out)) {
                return false;
            }
            done_bytes += item.size;
            ++files_done;
            if (on_progress) on_progress(done_bytes, std::max(total_bytes, done_bytes));
        }
    }

    if (files_downloaded_out) *files_downloaded_out = files_done;
    return true;
}

bool SftpClient::download_dir_as_tar(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::string_view remote_dir,
    std::string_view archive_root_name,
    const std::wstring& local_tar_wpath,
    const SftpProgressFn& on_progress,
    const std::atomic<bool>& cancel_flag,
    std::stop_token st,
    std::string& err_out,
    size_t* files_archived_out) {
    if (files_archived_out) *files_archived_out = 0;
    if (!ready_ && !init(transport, on_shell_data, st, err_out)) return false;

    static constexpr int kMaxDepth = 64;
    static constexpr size_t kMaxItems = 100000;

    std::string root_name(archive_root_name);
    if (root_name.empty() || !sftp_is_safe_entry_name(root_name)) {
        root_name = "folder";
    }

    // 1. Walk remote tree via pure SFTP v3 to compute exact total size and collect entries
    std::vector<WalkedItem> items;
    uint64_t total_bytes = 0;

    // Emit root directory entry first
    {
        SftpAttrs root_attrs{};
        std::string ignored;
        (void)stat_path(transport, on_shell_data, remote_dir, true, root_attrs, st, ignored);
        WalkedItem root_item;
        root_item.remote_path = std::string(remote_dir);
        root_item.rel_posix = root_name;
        root_item.is_dir = true;
        root_item.mode = root_attrs.has_perms() ? root_attrs.permissions : 0755u;
        root_item.mtime = root_attrs.has_mtime() ? root_attrs.mtime : static_cast<uint32_t>(std::time(nullptr));
        items.push_back(std::move(root_item));
    }

    struct PendingDir {
        std::string remote;
        std::string rel;
        int depth = 0;
    };
    std::deque<PendingDir> queue;
    queue.push_back({std::string(remote_dir), root_name, 0});

    while (!queue.empty()) {
        if (st.stop_requested() || cancel_flag.load(std::memory_order_acquire)) {
            err_out = "Archive download cancelled.";
            return false;
        }
        const PendingDir cur = std::move(queue.front());
        queue.pop_front();
        if (cur.depth > kMaxDepth) continue;

        std::vector<SftpEntry> entries;
        if (!list_dir(transport, on_shell_data, cur.remote, entries, st, err_out)) return false;

        for (const auto& e : entries) {
            if (e.is_symlink) continue; // Skip symlinks for loop/escape safety
            if (!sftp_is_safe_entry_name(e.name)) continue;
            if (items.size() >= kMaxItems) {
                err_out = "Folder exceeds maximum archive item limit (100,000 items).";
                return false;
            }
            const std::string child_remote = sftp_join_remote_path(cur.remote, e.name);
            const std::string child_rel = cur.rel + "/" + e.name;

            WalkedItem wi;
            wi.remote_path = child_remote;
            wi.rel_posix = child_rel;
            wi.is_dir = e.is_dir;
            wi.size = e.attrs.has_size() ? e.attrs.size : 0;
            wi.mode = e.attrs.has_perms() ? e.attrs.permissions : (e.is_dir ? 0755u : 0644u);
            wi.mtime = e.attrs.has_mtime() ? e.attrs.mtime : static_cast<uint32_t>(std::time(nullptr));
            wi.owner_name = e.owner_name;
            wi.group_name = e.group_name;
            items.push_back(std::move(wi));

            if (e.is_dir) {
                queue.push_back({child_remote, child_rel, cur.depth + 1});
            } else {
                total_bytes += e.attrs.has_size() ? e.attrs.size : 0;
            }
        }
    }

    // 2. Create local .tar archive file
    HANDLE hfile = CreateFileW(
        local_tar_wpath.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hfile == INVALID_HANDLE_VALUE) {
        err_out = "Could not create local .tar file (Win32 error " + std::to_string(GetLastError()) + ").";
        return false;
    }

    bool ok = true;
    uint64_t done_bytes = 0;
    size_t files_done = 0;
    if (on_progress) on_progress(0, total_bytes);

    for (const auto& item : items) {
        if (st.stop_requested() || cancel_flag.load(std::memory_order_acquire)) {
            err_out = "Archive download cancelled.";
            ok = false;
            break;
        }

        if (item.is_dir) {
            const auto hdr = sftp_make_tar_header_blocks(
                item.rel_posix, 0, item.mode, item.mtime, true, item.owner_name, item.group_name);
            if (!write_all_handle(hfile, hdr, err_out)) {
                ok = false;
                break;
            }
            continue;
        }

        // Open remote file for reading
        std::vector<uint8_t> handle;
        {
            const uint32_t id = next_id();
            WireWriter w(item.remote_path.size() + 24);
            w.write_byte(SftpMsg::Open);
            w.write_u32(id);
            w.write_string(item.remote_path);
            w.write_u32(SftpOpenFlag::Read);
            w.write_u32(0);
            if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) {
                ok = false;
                break;
            }
            std::vector<uint8_t> pkt;
            if (!recv_sftp_packet(transport, on_shell_data, pkt, 15000, st, err_out)) {
                ok = false;
                break;
            }
            if (pkt[0] == SftpMsg::Status) {
                uint32_t rid = 0, code = 0;
                std::string msg;
                (void)parse_status_packet(pkt, rid, code, msg);
                err_out = sftp_status_description(code, msg) + " (" + item.rel_posix + ")";
                ok = false;
                break;
            }
            if (pkt[0] != SftpMsg::Handle) {
                err_out = "Expected SSH_FXP_HANDLE while archiving.";
                ok = false;
                break;
            }
            WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
            uint32_t rid = 0;
            std::span<const uint8_t> h;
            if (!rd.read_u32(rid) || rid != id || !rd.read_bytes(h) || h.empty() || h.size() > kMaxHandleBytes) {
                err_out = "Invalid SFTP file handle while archiving.";
                ok = false;
                break;
            }
            handle.assign(h.begin(), h.end());
        }

        // Write exact POSIX ustar/PAX header before streaming file payload
        const uint64_t declared_size = item.size;
        const auto hdr = sftp_make_tar_header_blocks(
            item.rel_posix, declared_size, item.mode, item.mtime, false, item.owner_name, item.group_name);
        if (!write_all_handle(hfile, hdr, err_out)) {
            close_remote_handle(transport, on_shell_data, handle, st);
            ok = false;
            break;
        }

        uint64_t written_for_file = 0;
        while (written_for_file < declared_size && !st.stop_requested()) {
            if (cancel_flag.load(std::memory_order_acquire)) {
                err_out = "Archive download cancelled.";
                ok = false;
                break;
            }
            const uint32_t to_read = static_cast<uint32_t>(
                std::min<uint64_t>(kTransferChunkBytes, declared_size - written_for_file));
            const uint32_t id = next_id();
            WireWriter w(handle.size() + 32);
            w.write_byte(SftpMsg::Read);
            w.write_u32(id);
            w.write_bytes(handle);
            w.write_u64(written_for_file);
            w.write_u32(to_read);
            if (!send_sftp_packet(transport, on_shell_data, w.span(), st, err_out)) {
                ok = false;
                break;
            }

            std::vector<uint8_t> pkt;
            if (!recv_sftp_packet(transport, on_shell_data, pkt, 60000, st, err_out, &cancel_flag)) {
                ok = false;
                break;
            }
            if (pkt[0] == SftpMsg::Status) {
                uint32_t rid = 0, code = 0;
                std::string msg;
                (void)parse_status_packet(pkt, rid, code, msg);
                if (code == SftpStatus::Eof) break;
                err_out = sftp_status_description(code, msg);
                ok = false;
                break;
            }
            if (pkt[0] != SftpMsg::Data) {
                err_out = "Unexpected SFTP packet while archiving.";
                ok = false;
                break;
            }
            WireReader rd(std::span<const uint8_t>(pkt).subspan(1));
            uint32_t rid = 0;
            std::span<const uint8_t> data;
            if (!rd.read_u32(rid) || rid != id || !rd.read_bytes(data)) {
                err_out = "Malformed SSH_FXP_DATA while archiving.";
                ok = false;
                break;
            }
            if (data.empty()) break;

            const size_t take = static_cast<size_t>(
                std::min<uint64_t>(data.size(), declared_size - written_for_file));
            if (!write_all_handle(hfile, data.subspan(0, take), err_out)) {
                ok = false;
                break;
            }
            written_for_file += take;
            done_bytes += take;
            if (on_progress) on_progress(done_bytes, std::max(total_bytes, done_bytes));
        }

        close_remote_handle(transport, on_shell_data, handle, st);
        if (!ok) break;

        // If remote file shrank while archiving, zero-pad to declared_size so tar alignment stays intact
        if (written_for_file < declared_size) {
            if (!write_zeros_handle(hfile, declared_size - written_for_file, err_out)) {
                ok = false;
                break;
            }
        }
        // Pad file data to 512-byte POSIX tar block boundary
        const uint64_t pad = (512 - (declared_size % 512)) % 512;
        if (pad > 0 && !write_zeros_handle(hfile, pad, err_out)) {
            ok = false;
            break;
        }
        ++files_done;
    }

    // 3. Two 512-byte all-zero EOF blocks terminate every POSIX tar archive
    if (ok) {
        if (!write_zeros_handle(hfile, 1024, err_out)) {
            ok = false;
        }
    }

    CloseHandle(hfile);
    if (!ok) {
        DeleteFileW(local_tar_wpath.c_str()); // Clean up partial archive on cancel/error
        return false;
    }
    if (files_archived_out) *files_archived_out = files_done;
    return true;
}

} // namespace zt::ssh
