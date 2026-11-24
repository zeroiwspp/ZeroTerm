#include "test_harness.hpp"
#include "ssh/sftp_client.hpp"
#include "ssh/ssh_wire.hpp"

#include <string>
#include <vector>

using namespace zt::ssh;

ZT_TEST(sftp_packet_stream_framing_and_dos_bounds) {
    WireWriter p1(32);
    p1.write_byte(SftpMsg::Version);
    p1.write_u32(3);
    auto f1 = SftpPacketStream::frame(p1.span());

    WireWriter p2(32);
    p2.write_byte(SftpMsg::Status);
    p2.write_u32(42);
    p2.write_u32(SftpStatus::Ok);
    p2.write_string("ok");
    auto f2 = SftpPacketStream::frame(p2.span());

    // Coalesce both packets and feed 1 byte at a time to test arbitrary SSH chunk boundaries
    std::vector<uint8_t> combined;
    combined.insert(combined.end(), f1.begin(), f1.end());
    combined.insert(combined.end(), f2.begin(), f2.end());

    SftpPacketStream stream;
    std::vector<std::vector<uint8_t>> decoded;
    std::string err;
    for (uint8_t b : combined) {
        stream.push(std::span<const uint8_t>(&b, 1));
        std::vector<uint8_t> out;
        while (true) {
            auto r = stream.pop(out, err);
            ZT_ASSERT(r != SftpPacketStream::PopResult::ProtocolError);
            if (r == SftpPacketStream::PopResult::PacketReady) {
                decoded.push_back(std::move(out));
            } else {
                break;
            }
        }
    }
    ZT_ASSERT_EQ(decoded.size(), size_t{2});
    ZT_ASSERT_EQ(decoded[0][0], SftpMsg::Version);
    ZT_ASSERT_EQ(decoded[1][0], SftpMsg::Status);

    // Oversized packet length (> 256 KiB) must be rejected immediately (DoS mitigation)
    WireWriter bad_big(8);
    bad_big.write_u32(SftpPacketStream::kMaxPacketBytes + 1);
    stream.reset();
    stream.push(bad_big.span());
    std::vector<uint8_t> dummy;
    ZT_ASSERT(stream.pop(dummy, err) == SftpPacketStream::PopResult::ProtocolError);

    // Zero-length packet must be rejected
    WireWriter bad_zero(8);
    bad_zero.write_u32(0);
    stream.reset();
    stream.push(bad_zero.span());
    ZT_ASSERT(stream.pop(dummy, err) == SftpPacketStream::PopResult::ProtocolError);
}

ZT_TEST(sftp_attrs_and_permissions_parsing) {
    WireWriter w(64);
    w.write_u32(SftpAttrFlag::Size | SftpAttrFlag::UidGid | SftpAttrFlag::Permissions |
                SftpAttrFlag::AcModTime | SftpAttrFlag::Extended);
    w.write_u64(0x0000000123456789ULL);
    w.write_u32(1000);
    w.write_u32(1000);
    w.write_u32(0040755u); // directory rwxr-xr-x
    w.write_u32(1700000000u);
    w.write_u32(1700001234u);
    w.write_u32(1); // 1 extended pair
    w.write_string("vendor@example");
    w.write_string("val");

    WireReader rd(w.span());
    SftpAttrs a{};
    ZT_ASSERT(SftpPacketStream::parse_attrs(rd, a));
    ZT_ASSERT_EQ(a.size, uint64_t{0x0000000123456789ULL});
    ZT_ASSERT_EQ(a.uid, uint32_t{1000});
    ZT_ASSERT(a.has_uidgid());
    ZT_ASSERT_EQ(a.format_owner(), std::string("1000:1000"));
    ZT_ASSERT(a.is_dir());
    ZT_ASSERT(!a.is_symlink());
    ZT_ASSERT_EQ(a.format_permissions(), std::string("drwxr-xr-x"));

    SftpAttrs no_owner{};
    ZT_ASSERT_EQ(no_owner.format_owner(), std::string("—"));

    // OpenSSH SSH_FXP_NAME longname owner/group resolution
    SftpEntry e;
    e.attrs = a;
    e.longname = "drwxrwxr-x    2 zeroiwspp www-data     4096 Aug  1 14:05 playbooks";
    ZT_ASSERT(sftp_parse_longname_owner(e.longname, e.owner_name, e.group_name));
    ZT_ASSERT_EQ(e.display_owner(), std::string("zeroiwspp:www-data"));

    // Fallback to numeric uid:gid when longname is empty or non-POSIX
    SftpEntry fallback;
    fallback.attrs = a;
    ZT_ASSERT(!sftp_parse_longname_owner("invalid header", fallback.owner_name, fallback.group_name));
    ZT_ASSERT_EQ(fallback.display_owner(), std::string("1000:1000"));

    // Reject malicious extended attr count (> 64)
    WireWriter bad(16);
    bad.write_u32(SftpAttrFlag::Extended);
    bad.write_u32(999999u);
    WireReader bad_rd(bad.span());
    ZT_ASSERT(!SftpPacketStream::parse_attrs(bad_rd, a));
}

ZT_TEST(sftp_security_path_and_filename_sanitization) {
    ZT_ASSERT(sftp_is_safe_entry_name("nginx.conf"));
    ZT_ASSERT(sftp_is_safe_entry_name(".bashrc"));
    ZT_ASSERT(!sftp_is_safe_entry_name(""));
    ZT_ASSERT(!sftp_is_safe_entry_name("."));
    ZT_ASSERT(!sftp_is_safe_entry_name(".."));
    ZT_ASSERT(!sftp_is_safe_entry_name("../etc/passwd"));
    ZT_ASSERT(!sftp_is_safe_entry_name("sub/file"));
    ZT_ASSERT(!sftp_is_safe_entry_name("sub\\file"));
    ZT_ASSERT(!sftp_is_safe_entry_name("bad\nname"));
    ZT_ASSERT(!sftp_is_safe_entry_name(std::string_view("a\0b", 3)));

    // Windows filename sanitization (invalid chars, trailing dots/spaces, reserved device names)
    ZT_ASSERT_EQ(sftp_sanitize_windows_filename("report:2026*.pdf"), std::string("report_2026_.pdf"));
    ZT_ASSERT_EQ(sftp_sanitize_windows_filename("CON"), std::string("_CON"));
    ZT_ASSERT_EQ(sftp_sanitize_windows_filename("nul.txt"), std::string("_nul.txt"));
    ZT_ASSERT_EQ(sftp_sanitize_windows_filename("COM1.log"), std::string("_COM1.log"));
    ZT_ASSERT_EQ(sftp_sanitize_windows_filename("trailing... "), std::string("trailing"));
    ZT_ASSERT_EQ(sftp_sanitize_windows_filename(".."), std::string("downloaded_file"));

    // Remote POSIX path helpers
    ZT_ASSERT_EQ(sftp_join_remote_path("/", "etc"), std::string("/etc"));
    ZT_ASSERT_EQ(sftp_join_remote_path("/var/log/", "syslog"), std::string("/var/log/syslog"));
    ZT_ASSERT_EQ(sftp_parent_remote_path("/var/log/nginx"), std::string("/var/log"));
    ZT_ASSERT_EQ(sftp_parent_remote_path("/etc"), std::string("/"));
    ZT_ASSERT_EQ(sftp_parent_remote_path("/"), std::string("/"));
}
