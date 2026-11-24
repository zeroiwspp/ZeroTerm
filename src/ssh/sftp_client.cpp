#include "ssh/sftp_client.hpp"
#include "ssh/ssh_wire.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <ctime>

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
    std::string& err_out) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(100, timeout_ms));
    auto on_sftp = [this](std::span<const uint8_t> rx) { stream_.push(rx); };

    while (!st.stop_requested()) {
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
    std::string& err_out) {
    std::vector<uint8_t> pkt;
    if (!recv_sftp_packet(transport, on_shell_data, pkt, 15000, st, err_out)) return false;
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

bool SftpClient::init(
    SshTransport& transport,
    const std::function<void(std::span<const uint8_t>)>& on_shell_data,
    std::stop_token st,
    std::string& err_out) {
    if (ready_ && transport.sftp_open()) return true;
    reset();

    if (!transport.open_sftp_channel(on_shell_data, st, err_out)) {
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
        if (!recv_sftp_packet(transport, on_shell_data, pkt, 30000, st, err_out)) {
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
            if (!expect_status_ok(transport, on_shell_data, expected.id, st, err_out)) {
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

} // namespace zt::ssh
