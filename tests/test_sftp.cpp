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

ZT_TEST(sftp_jump_target_security_and_title_detection) {
    SftpJumpTarget t;

    // Valid targets (host alias, user@host, host:port, [ipv6]:port)
    ZT_ASSERT(sftp_parse_jump_target("db01.internal", t));
    ZT_ASSERT(t.user.empty());
    ZT_ASSERT_EQ(t.host, std::string("db01.internal"));
    ZT_ASSERT_EQ(t.port, uint16_t{0});

    ZT_ASSERT(sftp_parse_jump_target("  root@10.0.1.5:2222 ", t));
    ZT_ASSERT_EQ(t.user, std::string("root"));
    ZT_ASSERT_EQ(t.host, std::string("10.0.1.5"));
    ZT_ASSERT_EQ(t.port, uint16_t{2222});
    ZT_ASSERT_EQ(sftp_format_jump_target(t), std::string("root@10.0.1.5:2222"));

    ZT_ASSERT(sftp_parse_jump_target("ops@[2001:db8::1]:2200", t));
    ZT_ASSERT_EQ(t.user, std::string("ops"));
    ZT_ASSERT_EQ(t.host, std::string("2001:db8::1"));
    ZT_ASSERT_EQ(t.port, uint16_t{2200});

    // Valid sudo target specs (direct sudo:user and jumped user@host!sudo_user)
    ZT_ASSERT(sftp_parse_jump_target("sudo:uc4", t));
    ZT_ASSERT(t.host.empty());
    ZT_ASSERT(t.user.empty());
    ZT_ASSERT_EQ(t.sudo_user, std::string("uc4"));
    ZT_ASSERT_EQ(sftp_format_jump_target(t), std::string("sudo:uc4"));

    ZT_ASSERT(sftp_parse_jump_target("asa34776@uxmadmpps01:2222!uc4", t));
    ZT_ASSERT_EQ(t.user, std::string("asa34776"));
    ZT_ASSERT_EQ(t.host, std::string("uxmadmpps01"));
    ZT_ASSERT_EQ(t.port, uint16_t{2222});
    ZT_ASSERT_EQ(t.sudo_user, std::string("uc4"));
    ZT_ASSERT_EQ(sftp_format_jump_target(t), std::string("asa34776@uxmadmpps01:2222!uc4"));

    // Reject shell / ssh-flag injection attempts (including sudo specs)!
    ZT_ASSERT(!sftp_parse_jump_target("", t));
    ZT_ASSERT(!sftp_parse_jump_target("-oProxyCommand=calc", t));
    ZT_ASSERT(!sftp_parse_jump_target("user@-evilhost", t));
    ZT_ASSERT(!sftp_parse_jump_target("-baduser@host", t));
    ZT_ASSERT(!sftp_parse_jump_target("host;id", t));
    ZT_ASSERT(!sftp_parse_jump_target("host$(whoami)", t));
    ZT_ASSERT(!sftp_parse_jump_target("host`id`", t));
    ZT_ASSERT(!sftp_parse_jump_target("host -o StrictHostKeyChecking=no", t));
    ZT_ASSERT(!sftp_parse_jump_target("host:99999", t));
    ZT_ASSERT(!sftp_parse_jump_target("sudo:", t));
    ZT_ASSERT(!sftp_parse_jump_target("sudo:-root", t));
    ZT_ASSERT(!sftp_parse_jump_target("sudo:uc4;id", t));
    ZT_ASSERT(!sftp_parse_jump_target("host!uc4'evil", t));
    ZT_ASSERT(!sftp_parse_jump_target("host!a!b", t));

    // Safe sudo exec builder: no single quotes, '$', or backticks; rejects bad usernames
    const std::string sudo_cmd = sftp_build_sudo_exec_cmd("uc4");
    ZT_ASSERT(!sudo_cmd.empty());
    ZT_ASSERT(sudo_cmd.find("sudo -n -u uc4 -H --") != std::string::npos);
    ZT_ASSERT(sudo_cmd.find('\'') == std::string::npos);
    ZT_ASSERT(sudo_cmd.find('$') == std::string::npos);
    ZT_ASSERT(sudo_cmd.find('`') == std::string::npos);
    ZT_ASSERT(sftp_build_sudo_exec_cmd("-root").empty());
    ZT_ASSERT(sftp_build_sudo_exec_cmd("uc4;rm -rf /").empty());

    // OSC terminal title jump & sudo-switch detection
    auto d1 = sftp_detect_target_from_title("root@db01: /etc/nginx", "bastion01", "ops");
    ZT_ASSERT(d1.has_value());
    ZT_ASSERT_EQ(*d1, std::string("root@db01"));

    // Same host + SAME user should NOT trigger a banner
    ZT_ASSERT(!sftp_detect_target_from_title("zeroiwspp@bastion01: ~", "bastion01.corp.local", "zeroiwspp").has_value());
    ZT_ASSERT(!sftp_detect_target_from_title("zeroiwspp@bastion01: ~", "bastion01.corp.local").has_value());

    // Same host + DIFFERENT user (e.g. sudo -u uc4 -i on bastion) SHOULD trigger a switch banner
    auto d_sudo = sftp_detect_target_from_title("uc4@bastion01:~", "bastion01.corp.local", "asa34776");
    ZT_ASSERT(d_sudo.has_value());
    ZT_ASSERT_EQ(*d_sudo, std::string("uc4@bastion01"));

    // Distinct IPv4 addresses sharing first octet must NOT be treated as the same host
    auto d_ip = sftp_detect_target_from_title("ops@10.0.0.2:~", "10.0.0.1", "ops");
    ZT_ASSERT(d_ip.has_value());
    ZT_ASSERT_EQ(*d_ip, std::string("ops@10.0.0.2"));

    ZT_ASSERT(!sftp_detect_target_from_title("C:\\Program Files\\PowerShell\\7\\pwsh.exe", "bastion01", "ops").has_value());
}

ZT_TEST(sftp_posix_ustar_and_pax_tar_header_format) {
    auto verify_checksum = [](const uint8_t* blk) -> bool {
        uint32_t expected = 0;
        for (size_t i = 0; i < 512; ++i) {
            expected += (i >= 148 && i < 156) ? static_cast<uint32_t>(' ') : static_cast<uint32_t>(blk[i]);
        }
        uint32_t stored = 0;
        for (size_t i = 148; i < 154; ++i) {
            if (blk[i] < '0' || blk[i] > '7') return false;
            stored = (stored << 3) | static_cast<uint32_t>(blk[i] - '0');
        }
        return stored == expected && blk[154] == 0 && blk[155] == ' ';
    };

    // 1. Standard file header (<= 100 bytes path) -> single 512-byte ustar block
    const auto fhdr = sftp_make_tar_header_blocks("playbooks/ansible.cfg", 543, 0644, 1733000000, false, "uc4", "uc4");
    ZT_ASSERT_EQ(fhdr.size(), size_t{512});
    ZT_ASSERT(verify_checksum(fhdr.data()));
    ZT_ASSERT_EQ(fhdr[156], static_cast<uint8_t>('0'));
    ZT_ASSERT_EQ(std::string(reinterpret_cast<const char*>(fhdr.data())), std::string("playbooks/ansible.cfg"));
    ZT_ASSERT_EQ(std::string(reinterpret_cast<const char*>(fhdr.data() + 257)), std::string("ustar"));
    ZT_ASSERT_EQ(fhdr[263], static_cast<uint8_t>('0'));
    ZT_ASSERT_EQ(fhdr[264], static_cast<uint8_t>('0'));
    ZT_ASSERT_EQ(std::string(reinterpret_cast<const char*>(fhdr.data() + 265)), std::string("uc4"));

    // 2. Directory header -> trailing '/', typeflag '5', size 0
    const auto dhdr = sftp_make_tar_header_blocks("/playbooks/tasks", 4096, 0755, 1733000000, true, "uc4", "uc4");
    ZT_ASSERT_EQ(dhdr.size(), size_t{512});
    ZT_ASSERT(verify_checksum(dhdr.data()));
    ZT_ASSERT_EQ(dhdr[156], static_cast<uint8_t>('5'));
    ZT_ASSERT_EQ(std::string(reinterpret_cast<const char*>(dhdr.data())), std::string("playbooks/tasks/"));

    // 3. Long path (> 100 bytes) -> emits PAX 'x' extended header + padded PAX data + ustar header
    const std::string long_path =
        "pps_ansible_playbooks/very_deep_nested_directory_structure/sublevel_one/sublevel_two/sublevel_three/configuration_file_name.yml";
    ZT_ASSERT(long_path.size() > 100);
    const auto lhdr = sftp_make_tar_header_blocks(long_path, 1234, 0644, 1733000000, false, "uc4", "uc4");
    ZT_ASSERT_EQ(lhdr.size() % 512, size_t{0});
    ZT_ASSERT(lhdr.size() >= 1536);
    ZT_ASSERT(verify_checksum(lhdr.data()));                       // PAX header block
    ZT_ASSERT_EQ(lhdr[156], static_cast<uint8_t>('x'));            // PAX extended typeflag
    ZT_ASSERT(verify_checksum(lhdr.data() + lhdr.size() - 512));   // Final ustar header block
    ZT_ASSERT_EQ(lhdr[lhdr.size() - 512 + 156], static_cast<uint8_t>('0'));
    const std::string pax_payload(reinterpret_cast<const char*>(lhdr.data() + 512), lhdr.size() - 1024);
    ZT_ASSERT(pax_payload.find("path=" + long_path + "\n") != std::string::npos);
}
