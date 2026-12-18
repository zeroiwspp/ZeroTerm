#include "test_harness.hpp"

#include "config/config.hpp"
#include "config/profile_store.hpp"
#include "config/session_store.hpp"
#include "config/toml_mini.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>

ZT_TEST(config_toml_parser_and_app_config) {
    const char* sample = R"(
# Comment line
[window]
cols = 132
rows = 40
backdrop = "blur"
backdrop_blur = 24.0
opacity = 0.75
transparent_background = true

[font]
family = "JetBrains Mono"
size = 13.0

[background]
image = "C:\\Wallpapers\\dark.png"
opacity = 0.35
brightness = 0.85
blur = 12.0
fit = "contain"

[colors]
background = "#112233"
palette = [
  "#000000", "#AA0000",
  "#00AA00", "#AAAA00"
]

[keybinds]
copy = "Ctrl+Shift+C"
)";

    std::string err;
    auto cfg = zt::ConfigManager::load_from_string(sample, &err);
    ZT_ASSERT(err.empty());
    ZT_ASSERT(!cfg.allow_osc52_clipboard); // Off by default for security
    ZT_ASSERT(!cfg.mute_bell);             // Sound enabled by default
    ZT_ASSERT(cfg.scroll_on_paste);        // On by default for smooth UX
    cfg.scroll_on_paste = false;           // Verify roundtrip of explicit false
    cfg.mute_bell = true;                  // Verify roundtrip of mute_bell
    ZT_ASSERT_EQ(cfg.cols, 132);
    ZT_ASSERT_EQ(cfg.rows, 40);
    ZT_ASSERT_EQ(cfg.backdrop, zt::BackdropStyle::Blur);
    ZT_ASSERT(cfg.backdrop_blur > 23.5f && cfg.backdrop_blur < 24.5f);
    ZT_ASSERT(cfg.transparent_background);
    ZT_ASSERT_EQ(cfg.font_family, "JetBrains Mono");
    ZT_ASSERT_EQ(cfg.colors.background.r, 0x11);
    ZT_ASSERT_EQ(cfg.colors.background.g, 0x22);
    ZT_ASSERT_EQ(cfg.colors.background.b, 0x33);
    ZT_ASSERT_EQ(cfg.colors.ansi[1].r, 0xAA);
    ZT_ASSERT_EQ(cfg.colors.ansi[2].g, 0xAA);

    // Verify ConfigManager::save_to_file roundtrips cleanly
    const auto cfg_tmp = std::filesystem::temp_directory_path() / L"zeroterm_test_cfg.toml";
    std::error_code ec;
    std::filesystem::remove(cfg_tmp, ec);
    ZT_ASSERT(zt::ConfigManager::save_to_file(cfg, cfg_tmp, &err));
    const auto cfg2 = zt::ConfigManager::load_from_file(cfg_tmp, &err);
    ZT_ASSERT(err.empty());
    ZT_ASSERT_EQ(cfg2.cols, 132);
    ZT_ASSERT_EQ(cfg2.backdrop, zt::BackdropStyle::Blur);
    ZT_ASSERT(cfg2.backdrop_blur > 23.5f && cfg2.backdrop_blur < 24.5f);
    ZT_ASSERT(cfg2.transparent_background);
    ZT_ASSERT_EQ(cfg2.font_family, "JetBrains Mono");
    ZT_ASSERT_EQ(cfg2.background_image, "C:\\Wallpapers\\dark.png");
    ZT_ASSERT_EQ(cfg2.background_fit, zt::BackgroundFit::Contain);
    ZT_ASSERT(!cfg2.scroll_on_paste);
    ZT_ASSERT(cfg2.mute_bell);
    ZT_ASSERT_EQ(cfg2.colors.background.r, 0x11);
    std::filesystem::remove(cfg_tmp, ec);

    // Verify legacy Win11 backdrop strings migrate gracefully
    const auto leg_mica = zt::ConfigManager::load_from_string("[window]\nbackdrop = \"mica\"\nbackdrop_blur = 999\n");
    ZT_ASSERT_EQ(leg_mica.backdrop, zt::BackdropStyle::None);
    ZT_ASSERT(leg_mica.backdrop_blur <= 60.0f);
    const auto leg_acr = zt::ConfigManager::load_from_string("[window]\nbackdrop = \"acrylic\"\nbackdrop_blur = -5\n");
    ZT_ASSERT_EQ(leg_acr.backdrop, zt::BackdropStyle::Blur);
    ZT_ASSERT(leg_acr.backdrop_blur >= 0.0f);
}

ZT_TEST(config_profile_store_never_persists_secrets_to_disk) {
    const auto tmp = std::filesystem::temp_directory_path() / L"zeroterm_test_profiles.toml";
    std::error_code ec;
    std::filesystem::remove(tmp, ec);

    std::string created_id;
    bool cred_store_available = false;
    {
        zt::ProfileStore store(tmp);
        zt::SshProfile p;
        ZT_ASSERT(!p.forward_agent); // Off by default for security
        p.name = "Staging Box";
        p.host = "10.0.0.42";
        p.port = 2222;
        p.username = "deploy";
        p.auth_method = zt::AuthMethod::Password;
        p.group = "Staging";
        p.forward_agent = true;
        p.jump_host = "bastion-id-123";

        zt::SecureString pw("SuperSecretNeverWriteToToml!");
        const auto& saved = store.upsert(std::move(p), std::make_optional(pw.clone()), std::nullopt);
        created_id = saved.id;
        cred_store_available = saved.has_saved_password;

        std::string err;
        ZT_ASSERT(store.save(&err));
    }

    // Verify raw TOML on disk NEVER contains the password
    {
        std::ifstream in(tmp, std::ios::binary);
        std::ostringstream oss;
        oss << in.rdbuf();
        const std::string raw = oss.str();
        ZT_ASSERT(raw.find("SuperSecretNeverWriteToToml!") == std::string::npos);
        ZT_ASSERT(raw.find("Staging Box") != std::string::npos);
    }

    // Reload and verify metadata + cleanup credential manager entry
    {
        zt::ProfileStore reloaded(tmp);
        std::string err;
        ZT_ASSERT(reloaded.load(&err));
        ZT_ASSERT_EQ(reloaded.profiles().size(), 1u);
        ZT_ASSERT_EQ(reloaded.profiles()[0].host, "10.0.0.42");
        ZT_ASSERT_EQ(reloaded.profiles()[0].port, 2222);
        ZT_ASSERT(reloaded.profiles()[0].forward_agent);
        ZT_ASSERT_EQ(reloaded.profiles()[0].jump_host, std::string("bastion-id-123"));
        ZT_ASSERT_EQ(reloaded.profiles()[0].has_saved_password, cred_store_available);
        ZT_ASSERT(reloaded.remove(created_id));
    }

    std::filesystem::remove(tmp, ec);
}

ZT_TEST(config_session_store_roundtrip_and_smart_startup) {
    const auto tmp = std::filesystem::temp_directory_path() / L"zeroterm_test_sessions.toml";
    std::error_code ec;
    std::filesystem::remove(tmp, ec);

    std::string id1, id2;
    {
        zt::SessionStore store(tmp);
        ZT_ASSERT(store.startup_auto_session() == nullptr);

        // Session 1: 2 tabs -> Tab 0 has a horizontal split (SSH with SFTP + PowerShell), Tab 1 has CMD
        zt::SavedSession s1;
        s1.name = "Prod + Local";
        s1.active_tab = 0;

        zt::SavedTab tab0;
        tab0.active_leaf_order = 1;
        zt::SavedTreeNode root_split;
        root_split.is_split = true;
        root_split.horizontal = true;
        root_split.ratio = 0.6f;
        root_split.first_idx = 1;
        root_split.second_idx = 2;

        zt::SavedTreeNode ssh_leaf;
        ssh_leaf.is_split = false;
        ssh_leaf.pane.profile.kind = zt::ProfileKind::Ssh;
        ssh_leaf.pane.profile.id = "prof-1";
        ssh_leaf.pane.profile.name = "Web01";
        ssh_leaf.pane.profile.host = "10.0.0.10";
        ssh_leaf.pane.profile.port = 22;
        ssh_leaf.pane.profile.username = "ops";
        ssh_leaf.pane.profile.forward_agent = true;
        ssh_leaf.pane.sftp_open = true;
        ssh_leaf.pane.sftp_path = "/var/www";

        zt::SavedTreeNode ps_leaf;
        ps_leaf.is_split = false;
        ps_leaf.pane.profile = zt::SshProfile::make_powershell();

        tab0.nodes = {root_split, ssh_leaf, ps_leaf};

        zt::SavedTab tab1;
        zt::SavedTreeNode cmd_leaf;
        cmd_leaf.is_split = false;
        cmd_leaf.pane.profile = zt::SshProfile::make_cmd();
        tab1.nodes = {cmd_leaf};

        s1.tabs = {tab0, tab1};
        id1 = store.upsert(std::move(s1)).id;

        // With exactly 1 saved session, smart startup auto-selects it!
        ZT_ASSERT(store.startup_auto_session() != nullptr);
        ZT_ASSERT_EQ(store.startup_auto_session()->id, id1);

        // Add Session 2 -> with 2 unpinned sessions, smart startup returns nullptr (show chooser!)
        zt::SavedSession s2;
        s2.name = "Local Only";
        s2.tabs = {tab1};
        id2 = store.upsert(std::move(s2)).id;
        ZT_ASSERT(store.startup_auto_session() == nullptr);

        // Pin Session 2 as default -> smart startup selects Session 2
        store.toggle_default(id2);
        ZT_ASSERT(store.startup_auto_session() != nullptr);
        ZT_ASSERT_EQ(store.startup_auto_session()->id, id2);

        std::string err;
        ZT_ASSERT(store.save(&err));
    }

    // Reload from disk and verify exact split tree + SFTP path + default pin
    {
        zt::SessionStore reloaded(tmp);
        std::string err;
        ZT_ASSERT(reloaded.load(&err));
        ZT_ASSERT_EQ(reloaded.all().size(), size_t{2});

        const auto* r1 = reloaded.find_by_id(id1);
        ZT_ASSERT(r1 != nullptr);
        ZT_ASSERT_EQ(r1->tabs.size(), size_t{2});
        ZT_ASSERT_EQ(r1->pane_count(), size_t{3});
        ZT_ASSERT(r1->tabs[0].nodes[0].is_split);
        ZT_ASSERT(r1->tabs[0].nodes[0].horizontal);
        ZT_ASSERT_EQ(r1->tabs[0].nodes[1].pane.profile.host, std::string("10.0.0.10"));
        ZT_ASSERT(r1->tabs[0].nodes[1].pane.profile.forward_agent);
        ZT_ASSERT(r1->tabs[0].nodes[1].pane.sftp_open);
        ZT_ASSERT_EQ(r1->tabs[0].nodes[1].pane.sftp_path, std::string("/var/www"));
        ZT_ASSERT(r1->tabs[0].nodes[2].pane.profile.kind == zt::ProfileKind::PowerShell);
        ZT_ASSERT(r1->tabs[1].nodes[0].pane.profile.kind == zt::ProfileKind::Cmd);

        ZT_ASSERT(reloaded.startup_auto_session() != nullptr);
        ZT_ASSERT_EQ(reloaded.startup_auto_session()->id, id2);
    }

    std::filesystem::remove(tmp, ec);
}

ZT_TEST(config_profile_store_proxyjump_chain_and_cycle_guard) {
    const auto tmp = std::filesystem::temp_directory_path() / L"zeroterm_test_jump.toml";
    std::error_code ec;
    std::filesystem::remove(tmp, ec);

    zt::ProfileStore store(tmp);
    zt::SshProfile hop1;
    hop1.id = "hop-1";
    hop1.name = "Bastion1";
    hop1.host = "10.0.0.1";
    hop1.username = "ops";
    store.upsert(hop1);

    zt::SshProfile hop2;
    hop2.id = "hop-2";
    hop2.name = "Bastion2";
    hop2.host = "10.0.1.1";
    hop2.jump_host = "hop-1";
    store.upsert(hop2);

    zt::SshProfile target;
    target.id = "target-1";
    target.name = "ProdDB";
    target.host = "10.0.2.5";
    target.jump_host = "hop-2";
    store.upsert(target);

    // Multi-hop resolution returns outer-to-inner: [Bastion1, Bastion2]
    auto chain = store.resolve_jump_chain(target);
    ZT_ASSERT_EQ(chain.size(), size_t{2});
    ZT_ASSERT_EQ(chain[0].host, std::string("10.0.0.1"));
    ZT_ASSERT_EQ(chain[1].host, std::string("10.0.1.1"));

    // Inline user@host:port jump_host spec
    zt::SshProfile inline_target;
    inline_target.host = "192.168.10.20";
    inline_target.jump_host = "admin@gw.example.com:2222";
    auto chain2 = store.resolve_jump_chain(inline_target);
    ZT_ASSERT_EQ(chain2.size(), size_t{1});
    ZT_ASSERT_EQ(chain2[0].username, std::string("admin"));
    ZT_ASSERT_EQ(chain2[0].host, std::string("gw.example.com"));
    ZT_ASSERT_EQ(chain2[0].port, uint16_t{2222});

    // Cycle guard: A -> B -> A must terminate cleanly without infinite loop
    hop1.jump_host = "hop-2";
    store.upsert(hop1);
    auto cyclic = store.resolve_jump_chain(target);
    ZT_ASSERT_EQ(cyclic.size(), size_t{2});

    std::filesystem::remove(tmp, ec);
}
