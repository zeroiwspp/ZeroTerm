#pragma once

#include "config/config.hpp"
#include "config/profile_store.hpp"
#include "config/session_store.hpp"
#include "pty/conpty_session.hpp"
#include "ssh/ssh_session.hpp"
#include "ui/pane_layout.hpp"
#include "ui/renderer.hpp"
#include "ui/settings_view.hpp"
#include "ui/sftp_view.hpp"
#include "vt/buffer.hpp"
#include "vt/parser.hpp"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace zt::ui {

class MainWindow;

// A single live terminal pane (SSH, PowerShell, or CMD). Moves freely between splits, tabs, and windows!
struct Pane {
    uint64_t id = 0;
    std::atomic<HWND> owner_hwnd{nullptr};
    SshProfile profile;
    TerminalBuffer buffer;
    VtParser parser;
    SshSession ssh_session;
    ConPtySession pty_session;
    SessionState state = SessionState::Idle;
    std::string status_msg;
    std::atomic<bool> rx_notify_pending{false};
    std::unique_ptr<SftpView> sftp_view;
    bool sftp_open = false;
    bool paste_highlight_pending = false;
    int paste_start_abs_line = 0;
    int last_sent_cols = 0;
    int last_sent_rows = 0;

    Pane(uint64_t pid, HWND hwnd, const SshProfile& prof, int cols, int rows, int scrollback)
        : id(pid), owner_hwnd(hwnd), profile(prof), buffer(cols, rows, scrollback), parser(buffer),
          last_sent_cols(cols), last_sent_rows(rows) {}

    void send(std::string_view bytes) {
        if (profile.is_local()) pty_session.send(bytes);
        else ssh_session.send(bytes);
    }

    void resize_session(int cols, int rows) {
        last_sent_cols = cols;
        last_sent_rows = rows;
        if (profile.is_local()) pty_session.resize(cols, rows);
        else ssh_session.resize(cols, rows);
    }

    void disconnect() {
        if (profile.is_local()) pty_session.stop();
        else ssh_session.disconnect();
    }

    [[nodiscard]] size_t drain_rx(std::span<uint8_t> out) noexcept {
        return profile.is_local() ? pty_session.drain_rx(out) : ssh_session.drain_rx(out);
    }

    [[nodiscard]] std::string display_title() const {
        if (!buffer.title().empty()) return buffer.title();
        if (profile.kind == ProfileKind::PowerShell && !pty_session.shell_name().empty()) {
            return pty_session.shell_name();
        }
        if (!profile.name.empty()) return profile.name;
        return profile.username.empty() ? profile.host : (profile.username + "@" + profile.host);
    }
};

using PaneNode = SplitNode<Pane>;

struct Tab {
    uint64_t id = 0;
    bool is_settings = false;
    std::unique_ptr<PaneNode> root;
    uint64_t active_pane_id = 0;
    std::unique_ptr<SettingsView> settings_view;

    Tab(uint64_t tid, std::unique_ptr<Pane> initial_pane)
        : id(tid), is_settings(false),
          root(PaneNode::make_leaf(std::move(initial_pane))),
          active_pane_id(root && root->pane ? root->pane->id : 0) {}

    Tab(uint64_t tid, std::unique_ptr<PaneNode> tree, uint64_t focus_pane_id)
        : id(tid), is_settings(false), root(std::move(tree)), active_pane_id(focus_pane_id) {}

    Tab(uint64_t tid, SettingsCategory initial_cat)
        : id(tid), is_settings(true), settings_view(std::make_unique<SettingsView>()) {
        settings_view->set_category(initial_cat);
    }

    Pane* active_pane() noexcept {
        if (!root) return nullptr;
        if (auto* n = PaneNode::find_leaf_node(root.get(), active_pane_id)) return n->pane.get();
        Pane* first = root->first_pane();
        if (first) active_pane_id = first->id;
        return first;
    }

    [[nodiscard]] size_t pane_count() const noexcept {
        return root ? root->leaf_count() : 0;
    }
};

// Coordinates multiple independent ZeroTerm windows & cross-window drag-and-drop.
class WindowManager {
public:
    static WindowManager& instance();

    MainWindow* create_window(
        HINSTANCE hinst,
        int ncmdshow,
        std::optional<SshProfile> initial_profile = std::nullopt,
        std::optional<POINT> screen_pos = std::nullopt);

    MainWindow* create_window_with_tab(
        HINSTANCE hinst,
        std::unique_ptr<Tab> tab,
        POINT screen_pos);

    void on_window_destroyed(MainWindow* win);
    [[nodiscard]] MainWindow* find_window_at(POINT screen_pt) const noexcept;
    void clear_all_drag_overlays();
    [[nodiscard]] bool empty() const noexcept { return windows_.empty(); }

    int run_message_loop();

    static uint64_t next_id() noexcept;

private:
    std::vector<std::unique_ptr<MainWindow>> windows_;
};

class MainWindow {
public:
    MainWindow();
    ~MainWindow();

    MainWindow(const MainWindow&) = delete;
    MainWindow& operator=(const MainWindow&) = delete;

    [[nodiscard]] bool create(
        HINSTANCE hinst,
        int ncmdshow,
        std::optional<SshProfile> initial_profile = std::nullopt,
        std::unique_ptr<Tab> adopted_tab = nullptr,
        std::optional<POINT> screen_pos = std::nullopt);

    [[nodiscard]] HWND hwnd() const noexcept { return hwnd_; }
    [[nodiscard]] size_t tab_count() const noexcept { return tabs_.size(); }

    // Cross-window drag-and-drop helpers
    void set_drag_overlay(DragOverlay overlay);
    void clear_drag_overlay();
    void update_drop_preview(POINT screen_pt, const std::string& drag_label, uint64_t ignore_pane_id, bool allow_split);
    bool accept_dropped_tab(std::unique_ptr<Tab> tab, POINT screen_pt, bool allow_split);
    bool accept_dropped_pane(std::unique_ptr<Pane> pane, POINT screen_pt);

private:
    enum class DragKind : uint8_t {
        None,
        Splitter,
        Tab,
        Pane,
        SftpResize,
        Scrollbar,
    };

    struct HostKeyPromptReq {
        const HostKeyInfo* info = nullptr;
        bool trusted = false;
    };

    struct SecretPromptReq {
        std::string_view title;
        std::string_view message;
        bool allow_remember = false;
        bool remember = false;
        std::optional<SecureString> result;
    };

    struct StateUpdateMsg {
        uint64_t pane_id = 0;
        SessionState state = SessionState::Idle;
        std::string message;
    };

    struct SftpEventMsg {
        uint64_t pane_id = 0;
        SftpEvent ev;
    };

    static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);
    LRESULT handle_message(UINT msg, WPARAM wp, LPARAM lp);

    void apply_dwm_backdrop();
    void update_window_title();
    void rebind_pane_callbacks(Pane& pane);
    std::unique_ptr<Pane> create_and_connect_pane(const SshProfile& profile, int cols, int rows);

    void open_tab_for_profile(const SshProfile& profile);
    void adopt_tab(std::unique_ptr<Tab> tab, int insert_idx = -1);
    void duplicate_active_tab();
    void split_active_pane(SplitAxis axis);
    void split_pane_by_id(uint64_t pane_id, SplitAxis axis);
    void open_or_focus_settings_tab(SettingsCategory cat);
    SettingsCallbacks make_settings_callbacks();
    void apply_live_config_change();
    [[nodiscard]] bool save_current_session(const std::string& name, const std::string& overwrite_id);
    void restore_session(const SavedSession& sess);
    [[nodiscard]] std::string live_workspace_summary() const;

    void connect_pane(Pane& pane);
    void reconnect_active_pane();
    void toggle_active_sftp();
    void ensure_sftp_view(Pane& pane);
    [[nodiscard]] TopBarActions current_top_actions() const noexcept;
    [[nodiscard]] RectF current_sftp_rect() const noexcept;
    [[nodiscard]] SftpView* active_sftp_view() noexcept;
    void close_pane(uint64_t pane_id);
    void close_tab(size_t index);
    void select_tab(size_t index);
    void focus_adjacent_pane(int dx, int dy);
    void show_tab_context_menu(size_t tab_idx, float dip_x, float dip_y, POINT screen_pt);
    void show_new_tab_context_menu(float dip_x, float dip_y, POINT screen_pt);
    void show_sftp_context_menu(uint64_t pane_id, const SftpContextTarget& target, float dip_x, float dip_y);
    void execute_context_menu_command(UINT cmd);

    Tab* active_tab() noexcept;
    Pane* active_pane() noexcept;
    Pane* find_pane_by_id(uint64_t pane_id) noexcept;

    void collect_active_layout(
        std::vector<PaneNode::LeafLayout>& leaves,
        std::vector<PaneNode::SplitterLayout>& splitters);
    void resize_tab_panes(Tab& tab, bool notify_remote = true);
    void resize_all_tabs(bool notify_remote = true);

    void drain_pane_rx(Pane& pane);
    void perform_action(int action_id);
    void reload_config();
    void request_repaint() noexcept;

    HWND hwnd_ = nullptr;
    HINSTANCE hinst_ = nullptr;
    AppConfig config_{};
    ProfileStore profiles_;
    SessionStore sessions_;
    Renderer renderer_;

    std::vector<std::unique_ptr<Tab>> tabs_;
    size_t active_idx_ = 0;

    std::atomic<bool> closing_{false};
    bool focused_ = true;
    bool in_size_move_ = false;
    bool cursor_blink_on_ = true;
    bool selecting_ = false;
    bool selection_dragged_ = false;
    POINT sel_start_px_{};
    int sel_anchor_row_ = 0;
    int sel_anchor_col_ = 0;
    int sel_anchor_abs_line_ = 0;
    bool has_click_anchor_ = false;
    uint64_t selecting_pane_id_ = 0;
    bool ui_anim_timer_active_ = false;
    DWORD last_click_tick_ = 0;
    int click_streak_ = 0;
    int last_click_row_ = -1;
    int last_click_col_ = -1;

    // Drag state (splitter / tab / pane)
    DragKind drag_kind_ = DragKind::None;
    bool drag_started_ = false;
    POINT drag_start_px_{};
    int drag_tab_idx_ = -1;
    uint64_t drag_pane_id_ = 0;
    std::string drag_label_;
    PaneNode* drag_splitter_node_ = nullptr;
    RectF drag_splitter_parent_{};
    PaneNode* hover_splitter_node_ = nullptr;
    TabHitResult hover_tab_hit_{};
    TabHitKind caption_pressed_ = TabHitKind::None;
    float sftp_drawer_width_ = SftpView::kDefaultWidth;
    uint64_t hover_pane_hdr_id_ = 0;
    PaneHeaderHit hover_pane_hdr_hit_ = PaneHeaderHit::None;
    uint64_t hover_scrollbar_pane_id_ = 0;
    uint64_t drag_scrollbar_pane_id_ = 0;
    float drag_scrollbar_grab_offset_ = 0.0f;
    RectF drag_scrollbar_pane_rect_{};
    bool drag_scrollbar_show_hdr_ = false;
    bool mouse_tracking_leave_ = false;
    DragOverlay drag_overlay_{};
    ContextMenu context_menu_{};
    uint64_t sftp_ctx_pane_id_ = 0;
    SftpContextTarget sftp_ctx_target_{};
};

} // namespace zt::ui
