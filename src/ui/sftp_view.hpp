#pragma once

#include "config/config.hpp"
#include "ssh/ssh_session.hpp"
#include "ui/settings_view.hpp"

#include <d2d1.h>
#include <dwrite.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace zt::ui {

struct SftpContextTarget {
    std::string remote_path;
    std::string name;
    bool is_dir = false;
    bool navigable = false;
};

struct SftpCallbacks {
    std::function<void(const std::string& remote_dir)> on_navigate;
    std::function<void(const std::string& remote_path, const std::string& suggested_name)> on_download;
    std::function<void(const std::string& remote_dir)> on_upload_pick;
    std::function<void(const std::string& remote_path)> on_mkdir;
    std::function<void(const std::string& remote_path, bool is_dir)> on_delete;
    std::function<void(const std::string& old_path, const std::string& new_path)> on_rename;
    std::function<void(const std::string& jump_target)> on_set_jump_target;
    std::function<void()> on_cancel_transfer;
    std::function<void()> on_close;
};

// Modern native Direct2D SFTP browser drawer (docked alongside live SSH terminal).
class SftpView {
public:
    static constexpr float kDefaultWidth = 560.0f;
    static constexpr float kMinWidth = 310.0f;

    void set_callbacks(SftpCallbacks cb) { cb_ = std::move(cb); }
    void set_host_label(std::string label) { host_label_ = std::move(label); }
    void set_detected_jump_target(std::string target) { detected_jump_target_ = std::move(target); }
    void set_loading(bool loading) { loading_ = loading; }

    void apply_event(const SftpEvent& ev);
    void reset();

    [[nodiscard]] const std::string& current_path() const noexcept { return current_path_; }
    [[nodiscard]] bool has_text_focus() const noexcept { return focus_ != TextFocus::None; }
    [[nodiscard]] bool is_dragging_col() const noexcept { return drag_col_idx_ >= 0; }
    [[nodiscard]] bool is_over_col_divider(float x, float y) const noexcept;
    [[nodiscard]] bool needs_animation_tick() const noexcept { return !status_text_.empty() && status_auto_fade_ && !status_is_error_; }

    void render(
        ID2D1HwndRenderTarget* target,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        D2D1_RECT_F bounds,
        const AppConfig& config,
        bool cursor_blink_on);

    bool on_mouse_down(float x, float y, bool is_double_click);
    [[nodiscard]] std::optional<SftpContextTarget> hit_test_row_for_context(float x, float y);
    void start_rename_prompt(const std::string& name, bool is_dir);
    void start_delete_prompt(const std::string& name, bool is_dir);
    bool on_mouse_move(float x, float y);
    void on_mouse_up() noexcept { drag_col_idx_ = -1; }
    bool on_mouse_wheel(int wheel_delta);
    bool on_key_down(WPARAM vk);
    bool on_char(wchar_t ch);

    void clear_hover() noexcept {
        hover_idx_ = -1;
        hover_row_ = -1;
    }

private:
    enum class HitKind : uint8_t {
        CloseBtn,
        UpBtn,
        RefreshBtn,
        PathInput,
        UploadBtn,
        MkdirBtn,
        HiddenToggle,
        FilterInput,
        PromptInput,
        PromptConfirm,
        PromptCancel,
        Row,
        RowDownload,
        RowRename,
        RowDelete,
        TransferCancel,
        ColDivider,
        JumpTargetBtn,
        JumpResetBtn,
        JumpToDetectedBtn,
    };

    struct HitRect {
        D2D1_RECT_F rc{};
        HitKind kind = HitKind::Row;
        int index = -1;
    };

    enum class TextFocus : uint8_t {
        None,
        Path,
        Filter,
        Prompt,
    };

    enum class InlinePrompt : uint8_t {
        None,
        Mkdir,
        Rename,
        DeleteConfirm,
        JumpTarget,
    };

    void rebuild_filtered();
    void commit_text_focus();
    void execute_prompt_confirm();
    void set_status(std::string msg, bool is_error, bool auto_fade) noexcept;
    std::string* active_text_buf() noexcept;

    SftpCallbacks cb_{};
    std::string host_label_;
    std::string active_jump_target_;
    std::string detected_jump_target_;
    std::string current_path_ = ".";
    std::string path_edit_;
    std::string filter_text_;
    std::vector<ssh::SftpEntry> all_entries_;
    std::vector<size_t> visible_indices_;

    bool show_hidden_ = false;
    bool loading_ = false;

    // Transfer & status banner
    bool transferring_ = false;
    bool transfer_is_upload_ = false;
    std::string transfer_name_;
    uint64_t transfer_done_ = 0;
    uint64_t transfer_total_ = 0;
    std::string status_text_;
    bool status_is_error_ = false;
    bool status_auto_fade_ = false;
    uint64_t status_set_tick_ = 0;

    // Inline prompt state (Mkdir / Rename / Delete confirmation)
    InlinePrompt prompt_kind_ = InlinePrompt::None;
    std::string prompt_input_;
    std::string prompt_target_name_;
    bool prompt_target_is_dir_ = false;

    // Interaction & scrolling
    TextFocus focus_ = TextFocus::None;
    float scroll_y_ = 0.0f;
    float max_scroll_y_ = 0.0f;
    int selected_vis_ = -1;
    int hover_idx_ = -1;
    int hover_row_ = -1;
    int drag_col_idx_ = -1;
    float drag_start_x_ = 0.0f;
    float drag_start_size_w_ = 64.0f;
    float drag_start_owner_w_ = 132.0f;
    float drag_start_perms_w_ = 82.0f;
    float drag_start_mtime_w_ = 108.0f;
    float col_size_w_ = 64.0f;
    float col_owner_w_ = 132.0f;
    float col_perms_w_ = 82.0f;
    float col_mtime_w_ = 108.0f;
    D2D1_RECT_F last_bounds_{};
    std::vector<HitRect> hits_;
};

} // namespace zt::ui
