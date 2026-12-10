#include "config/session_store.hpp"
#include "config/toml_mini.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>
#include <unordered_map>

namespace zt {

namespace {

const char* profile_kind_to_string(ProfileKind k) noexcept {
    switch (k) {
    case ProfileKind::PowerShell: return "powershell";
    case ProfileKind::Cmd:        return "cmd";
    case ProfileKind::Ssh:
    default:                      return "ssh";
    }
}

ProfileKind profile_kind_from_string(std::string_view s) noexcept {
    if (s == "powershell") return ProfileKind::PowerShell;
    if (s == "cmd")        return ProfileKind::Cmd;
    return ProfileKind::Ssh;
}

bool validate_tree_acyclic(const std::vector<SavedTreeNode>& nodes, int idx, int depth) noexcept {
    if (depth > 32 || idx < 0 || static_cast<size_t>(idx) >= nodes.size()) return false;
    const auto& n = nodes[static_cast<size_t>(idx)];
    if (!n.is_split) return true;
    return validate_tree_acyclic(nodes, n.first_idx, depth + 1) &&
           validate_tree_acyclic(nodes, n.second_idx, depth + 1);
}

} // namespace

size_t SavedTab::leaf_count() const noexcept {
    size_t c = 0;
    for (const auto& n : nodes) {
        if (!n.is_split) ++c;
    }
    return c;
}

size_t SavedSession::pane_count() const noexcept {
    size_t c = 0;
    for (const auto& t : tabs) c += t.leaf_count();
    return c;
}

std::string SavedSession::summary() const {
    size_t ssh_n = 0, ps_n = 0, cmd_n = 0;
    std::vector<std::string> preview_names;
    for (const auto& t : tabs) {
        for (const auto& n : t.nodes) {
            if (n.is_split) continue;
            const auto& p = n.pane.profile;
            if (p.kind == ProfileKind::PowerShell) {
                ++ps_n;
                if (preview_names.size() < 3) preview_names.push_back("PowerShell");
            } else if (p.kind == ProfileKind::Cmd) {
                ++cmd_n;
                if (preview_names.size() < 3) preview_names.push_back("CMD");
            } else {
                ++ssh_n;
                if (preview_names.size() < 3) {
                    preview_names.push_back(!p.name.empty() ? p.name : p.host);
                }
            }
        }
    }
    const size_t panes = ssh_n + ps_n + cmd_n;
    std::string out = std::to_string(tabs.size()) + (tabs.size() == 1 ? " tab" : " tabs") +
                      " · " + std::to_string(panes) + (panes == 1 ? " pane" : " panes");

    std::vector<std::string> parts;
    if (ssh_n > 0) parts.push_back(std::to_string(ssh_n) + " SSH");
    if (ps_n > 0)  parts.push_back(std::to_string(ps_n) + " PS");
    if (cmd_n > 0) parts.push_back(std::to_string(cmd_n) + " CMD");
    if (!parts.empty()) {
        out += " (";
        for (size_t i = 0; i < parts.size(); ++i) {
            if (i > 0) out += ", ";
            out += parts[i];
        }
        out += ")";
    }
    if (!preview_names.empty()) {
        out += "  —  ";
        for (size_t i = 0; i < preview_names.size(); ++i) {
            if (i > 0) out += ", ";
            out += preview_names[i];
        }
        if (panes > preview_names.size()) out += ", ...";
    }
    return out;
}

SessionStore::SessionStore(std::filesystem::path path) : path_(std::move(path)) {}

std::string SessionStore::current_timestamp() {
    const time_t now = std::time(nullptr);
    tm local_tm{};
    if (localtime_s(&local_tm, &now) != 0) return {};
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d",
                  local_tm.tm_year + 1900, local_tm.tm_mon + 1, local_tm.tm_mday,
                  local_tm.tm_hour, local_tm.tm_min);
    return buf;
}

bool SessionStore::load(std::string* error_out) {
    sessions_.clear();
    if (!std::filesystem::exists(path_)) {
        return true;
    }

    std::ifstream in(path_, std::ios::binary);
    if (!in) {
        if (error_out) *error_out = "Unable to open sessions.toml";
        return false;
    }
    std::ostringstream oss;
    oss << in.rdbuf();

    auto parsed = toml::parse(oss.str());
    if (!parsed.ok) {
        if (error_out) *error_out = parsed.error;
        return false;
    }

    std::unordered_map<std::string, size_t> id_to_idx;

    // 1. Parse [[sessions]]
    if (const auto* s_arr = toml::find_array(parsed.root, "sessions")) {
        for (const auto& elem : *s_arr) {
            const auto* tbl = elem.as_table();
            if (!tbl) continue;
            SavedSession s;
            s.id = std::string(toml::find_string(*tbl, "id").value_or(""));
            if (s.id.empty()) s.id = ProfileStore::generate_id();
            s.name = std::string(toml::find_string(*tbl, "name").value_or("Saved Session"));
            s.saved_at = std::string(toml::find_string(*tbl, "saved_at").value_or(""));
            s.is_default = toml::find_bool(*tbl, "is_default").value_or(false);
            s.active_tab = static_cast<int>(std::max<int64_t>(0, toml::find_int(*tbl, "active_tab").value_or(0)));
            id_to_idx[s.id] = sessions_.size();
            sessions_.push_back(std::move(s));
        }
    }

    // 2. Parse [[tabs]]
    if (const auto* t_arr = toml::find_array(parsed.root, "tabs")) {
        for (const auto& elem : *t_arr) {
            const auto* tbl = elem.as_table();
            if (!tbl) continue;
            const std::string sid(toml::find_string(*tbl, "session_id").value_or(""));
            auto it = id_to_idx.find(sid);
            if (it == id_to_idx.end()) continue;
            const int tidx = static_cast<int>(toml::find_int(*tbl, "tab_index").value_or(-1));
            if (tidx < 0 || tidx >= 64) continue;
            auto& sess = sessions_[it->second];
            if (static_cast<size_t>(tidx) >= sess.tabs.size()) {
                sess.tabs.resize(static_cast<size_t>(tidx + 1));
            }
            sess.tabs[static_cast<size_t>(tidx)].active_leaf_order =
                static_cast<int>(std::max<int64_t>(0, toml::find_int(*tbl, "active_leaf").value_or(0)));
        }
    }

    // 3. Parse [[nodes]]
    if (const auto* n_arr = toml::find_array(parsed.root, "nodes")) {
        for (const auto& elem : *n_arr) {
            const auto* tbl = elem.as_table();
            if (!tbl) continue;
            const std::string sid(toml::find_string(*tbl, "session_id").value_or(""));
            auto it = id_to_idx.find(sid);
            if (it == id_to_idx.end()) continue;
            const int tidx = static_cast<int>(toml::find_int(*tbl, "tab_index").value_or(-1));
            const int nidx = static_cast<int>(toml::find_int(*tbl, "node_index").value_or(-1));
            if (tidx < 0 || tidx >= 64 || nidx < 0 || nidx >= 128) continue;

            auto& sess = sessions_[it->second];
            if (static_cast<size_t>(tidx) >= sess.tabs.size()) {
                sess.tabs.resize(static_cast<size_t>(tidx + 1));
            }
            auto& tab = sess.tabs[static_cast<size_t>(tidx)];
            if (static_cast<size_t>(nidx) >= tab.nodes.size()) {
                tab.nodes.resize(static_cast<size_t>(nidx + 1));
            }

            SavedTreeNode node;
            node.is_split = toml::find_bool(*tbl, "is_split").value_or(false);
            if (node.is_split) {
                node.horizontal = toml::find_bool(*tbl, "horizontal").value_or(true);
                node.ratio = std::clamp(static_cast<float>(toml::find_number(*tbl, "ratio").value_or(0.5)), 0.15f, 0.85f);
                node.first_idx = static_cast<int>(toml::find_int(*tbl, "first_idx").value_or(-1));
                node.second_idx = static_cast<int>(toml::find_int(*tbl, "second_idx").value_or(-1));
            } else {
                const ProfileKind kind = profile_kind_from_string(toml::find_string(*tbl, "kind").value_or("ssh"));
                if (kind == ProfileKind::PowerShell) {
                    node.pane.profile = SshProfile::make_powershell();
                } else if (kind == ProfileKind::Cmd) {
                    node.pane.profile = SshProfile::make_cmd();
                } else {
                    SshProfile p;
                    p.kind = ProfileKind::Ssh;
                    p.id = std::string(toml::find_string(*tbl, "profile_id").value_or(""));
                    p.name = std::string(toml::find_string(*tbl, "name").value_or(""));
                    p.host = std::string(toml::find_string(*tbl, "host").value_or(""));
                    p.port = static_cast<uint16_t>(std::clamp<int64_t>(toml::find_int(*tbl, "port").value_or(22), 1, 65535));
                    p.username = std::string(toml::find_string(*tbl, "username").value_or(""));
                    p.auth_method = auth_method_from_string(toml::find_string(*tbl, "auth_method").value_or("auto"));
                    p.key_path = std::string(toml::find_string(*tbl, "key_path").value_or(""));
                    p.color_tag = std::string(toml::find_string(*tbl, "color_tag").value_or(""));
                    p.keepalive_sec = static_cast<int>(std::clamp<int64_t>(toml::find_int(*tbl, "keepalive_sec").value_or(30), 0, 600));
                    p.strict_host_key = toml::find_bool(*tbl, "strict_host_key").value_or(true);
                    p.forward_agent = toml::find_bool(*tbl, "forward_agent").value_or(false);
                    p.jump_host = std::string(toml::find_string(*tbl, "jump_host").value_or(""));
                    if (p.name.empty()) p.name = p.host;
                    node.pane.profile = std::move(p);
                    node.pane.sftp_open = toml::find_bool(*tbl, "sftp_open").value_or(false);
                    node.pane.sftp_path = std::string(toml::find_string(*tbl, "sftp_path").value_or(""));
                }
            }
            tab.nodes[static_cast<size_t>(nidx)] = std::move(node);
        }
    }

    // 4. Prune malformed/empty tabs or sessions (validate acyclic trees!)
    for (auto& s : sessions_) {
        std::erase_if(s.tabs, [](const SavedTab& t) {
            return t.nodes.empty() || !validate_tree_acyclic(t.nodes, 0, 0);
        });
        if (!s.tabs.empty()) {
            s.active_tab = std::clamp(s.active_tab, 0, static_cast<int>(s.tabs.size()) - 1);
        } else {
            s.active_tab = 0;
        }
    }
    std::erase_if(sessions_, [](const SavedSession& s) { return s.tabs.empty(); });
    return true;
}

bool SessionStore::save(std::string* error_out) const {
    std::error_code ec;
    if (path_.has_parent_path()) {
        std::filesystem::create_directories(path_.parent_path(), ec);
    }

    std::filesystem::path tmp = path_;
    tmp += L".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            if (error_out) *error_out = "Unable to open temporary sessions file for writing.";
            return false;
        }
        out << "# ZeroTerm Saved Sessions (passwords and passphrases are NEVER stored here)\n\n";

        for (const auto& s : sessions_) {
            out << "[[sessions]]\n";
            out << "id = " << toml::quote_string(s.id) << "\n";
            out << "name = " << toml::quote_string(s.name) << "\n";
            out << "saved_at = " << toml::quote_string(s.saved_at) << "\n";
            out << "is_default = " << (s.is_default ? "true" : "false") << "\n";
            out << "active_tab = " << s.active_tab << "\n\n";

            for (size_t ti = 0; ti < s.tabs.size(); ++ti) {
                const auto& t = s.tabs[ti];
                out << "[[tabs]]\n";
                out << "session_id = " << toml::quote_string(s.id) << "\n";
                out << "tab_index = " << ti << "\n";
                out << "active_leaf = " << t.active_leaf_order << "\n\n";

                for (size_t ni = 0; ni < t.nodes.size(); ++ni) {
                    const auto& n = t.nodes[ni];
                    out << "[[nodes]]\n";
                    out << "session_id = " << toml::quote_string(s.id) << "\n";
                    out << "tab_index = " << ti << "\n";
                    out << "node_index = " << ni << "\n";
                    out << "is_split = " << (n.is_split ? "true" : "false") << "\n";
                    if (n.is_split) {
                        out << "horizontal = " << (n.horizontal ? "true" : "false") << "\n";
                        out << "ratio = " << n.ratio << "\n";
                        out << "first_idx = " << n.first_idx << "\n";
                        out << "second_idx = " << n.second_idx << "\n\n";
                    } else {
                        const auto& p = n.pane.profile;
                        out << "kind = " << toml::quote_string(profile_kind_to_string(p.kind)) << "\n";
                        if (p.kind == ProfileKind::Ssh) {
                            if (!p.id.empty()) out << "profile_id = " << toml::quote_string(p.id) << "\n";
                            out << "name = " << toml::quote_string(p.name) << "\n";
                            out << "host = " << toml::quote_string(p.host) << "\n";
                            out << "port = " << p.port << "\n";
                            out << "username = " << toml::quote_string(p.username) << "\n";
                            out << "auth_method = " << toml::quote_string(auth_method_to_string(p.auth_method)) << "\n";
                            if (!p.key_path.empty()) out << "key_path = " << toml::quote_string(p.key_path) << "\n";
                            if (!p.color_tag.empty()) out << "color_tag = " << toml::quote_string(p.color_tag) << "\n";
                            out << "keepalive_sec = " << p.keepalive_sec << "\n";
                            out << "strict_host_key = " << (p.strict_host_key ? "true" : "false") << "\n";
                            if (p.forward_agent) out << "forward_agent = true\n";
                            if (!p.jump_host.empty()) out << "jump_host = " << toml::quote_string(p.jump_host) << "\n";
                            if (n.pane.sftp_open) {
                                out << "sftp_open = true\n";
                                if (!n.pane.sftp_path.empty()) {
                                    out << "sftp_path = " << toml::quote_string(n.pane.sftp_path) << "\n";
                                }
                            }
                        }
                        out << "\n";
                    }
                }
            }
        }
        out.flush();
        if (!out) {
            if (error_out) *error_out = "Failed to flush sessions file.";
            return false;
        }
    }

    if (!MoveFileExW(tmp.c_str(), path_.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        if (error_out) *error_out = "Atomic replace of sessions.toml failed.";
        return false;
    }
    return true;
}

const SavedSession* SessionStore::find_by_id(std::string_view id) const noexcept {
    for (const auto& s : sessions_) {
        if (s.id == id) return &s;
    }
    return nullptr;
}

const SavedSession* SessionStore::startup_auto_session() const noexcept {
    if (sessions_.empty()) return nullptr;
    if (sessions_.size() == 1) return &sessions_.front();
    for (const auto& s : sessions_) {
        if (s.is_default) return &s;
    }
    return nullptr;
}

SavedSession& SessionStore::upsert(SavedSession session) {
    if (session.id.empty()) session.id = ProfileStore::generate_id();
    if (session.saved_at.empty()) session.saved_at = current_timestamp();
    if (session.is_default) {
        for (auto& existing : sessions_) existing.is_default = false;
    }
    for (auto& existing : sessions_) {
        if (existing.id == session.id) {
            existing = std::move(session);
            return existing;
        }
    }
    sessions_.push_back(std::move(session));
    return sessions_.back();
}

bool SessionStore::remove(std::string_view id) {
    const auto before = sessions_.size();
    std::erase_if(sessions_, [&](const SavedSession& s) { return s.id == id; });
    return sessions_.size() != before;
}

void SessionStore::toggle_default(std::string_view id) {
    bool was_default = false;
    for (const auto& s : sessions_) {
        if (s.id == id) {
            was_default = s.is_default;
            break;
        }
    }
    for (auto& s : sessions_) {
        s.is_default = (!was_default && s.id == id);
    }
}

} // namespace zt
