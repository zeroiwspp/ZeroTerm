#pragma once

#include "config/profile_store.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace zt {

struct SavedPaneSpec {
    SshProfile profile{};
    bool sftp_open = false;
    std::string sftp_path;
};

struct SavedTreeNode {
    bool is_split = false;
    bool horizontal = true; // true = left|right, false = top/bottom
    float ratio = 0.5f;
    int first_idx = -1;
    int second_idx = -1;
    SavedPaneSpec pane{};
};

struct SavedTab {
    std::vector<SavedTreeNode> nodes; // node[0] is the root of the binary split tree
    int active_leaf_order = 0;

    [[nodiscard]] size_t leaf_count() const noexcept;
};

struct SavedSession {
    std::string id;
    std::string name;
    std::string saved_at;
    bool is_default = false; // Pin as default startup session when multiple sessions exist
    int active_tab = 0;
    std::vector<SavedTab> tabs;

    [[nodiscard]] size_t pane_count() const noexcept;
    [[nodiscard]] std::string summary() const;
};

// Persists named workspace snapshots (tabs, split trees, SSH/PS/CMD profiles, SFTP drawer state)
// to %APPDATA%\ZeroTerm\sessions.toml. Never writes passwords or passphrases to disk.
class SessionStore {
public:
    explicit SessionStore(std::filesystem::path path);

    bool load(std::string* error_out = nullptr);
    bool save(std::string* error_out = nullptr) const;

    [[nodiscard]] const std::vector<SavedSession>& all() const noexcept { return sessions_; }
    [[nodiscard]] const SavedSession* find_by_id(std::string_view id) const noexcept;

    // Smart startup resolver:
    // - 0 sessions -> nullptr (open Profiles)
    // - 1 session  -> returns that single session (instant restore!)
    // - 2+ sessions -> returns starred default session if one is pinned, else nullptr (show chooser!)
    [[nodiscard]] const SavedSession* startup_auto_session() const noexcept;

    SavedSession& upsert(SavedSession session);
    bool remove(std::string_view id);
    void toggle_default(std::string_view id);

    [[nodiscard]] static std::string current_timestamp();

private:
    std::filesystem::path path_;
    std::vector<SavedSession> sessions_;
};

} // namespace zt
