#pragma once

#include "config/config.hpp"
#include "config/profile_store.hpp"
#include "config/session_store.hpp"
#include "core/secure_string.hpp"

#include <windows.h>
#include <d2d1.h>
#include <dwrite.h>

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace zt::ui {

enum class SettingsCategory : uint8_t {
    Profiles = 0,
    Sessions = 1,
    Appearance = 2,
    Terminal = 3,
    SshSecurity = 4,
    Hotkeys = 5,
    About = 6,
};

struct SettingsFonts {
    IDWriteTextFormat* body = nullptr;       // 13pt Regular
    IDWriteTextFormat* body_bold = nullptr;  // 13pt SemiBold
    IDWriteTextFormat* sub = nullptr;        // 11.5pt Regular
    IDWriteTextFormat* heading = nullptr;    // 21pt Light/Regular
    IDWriteTextFormat* mono = nullptr;       // 12pt Monospace
};

struct SettingsCallbacks {
    std::function<void(const SshProfile&)> on_connect_profile;
    std::function<void()> on_config_changed;
    std::function<std::string()> on_browse_key_file;
    std::function<std::string()> on_browse_image_file;
    std::function<void()> on_open_config_file;
    std::function<void()> on_open_config_folder;
    std::function<void(std::wstring_view url)> on_open_url;
    std::function<std::string()> on_read_clipboard;
    std::function<void(std::string_view text)> on_copy_clipboard;
    std::function<void()> on_repaint;
    std::function<bool(const std::string& name, const std::string& overwrite_id)> on_save_session;
    std::function<void(const std::string& session_id)> on_launch_session;
    std::function<void(const std::string& session_id)> on_delete_session;
    std::function<void(const std::string& session_id)> on_toggle_default_session;
};

// Sleek Tabby-inspired Direct2D in-tab Settings & SSH Profiles view (zero third-party deps).
class SettingsView {
public:
    SettingsView() = default;
    ~SettingsView();

    void set_category(SettingsCategory cat) noexcept;
    [[nodiscard]] SettingsCategory category() const noexcept { return category_; }

    void open_new_profile_editor();
    void set_toast(std::string msg);
    void set_startup_chooser(bool v) noexcept { startup_chooser_ = v; }
    [[nodiscard]] bool needs_animation_tick() const noexcept { return !toast_msg_.empty(); }

    void render(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        D2D1_RECT_F bounds,
        const AppConfig& config,
        const ProfileStore& profiles,
        const SessionStore* sessions,
        std::string_view live_workspace_summary,
        bool caret_on);

    // Mouse & keyboard interaction (coordinates in DIPs)
    bool on_mouse_move(float x, float y);
    bool on_mouse_down(float x, float y, AppConfig& config, ProfileStore& profiles, const SettingsCallbacks& cb);
    bool on_mouse_dblclick(float x, float y, const ProfileStore& profiles, const SettingsCallbacks& cb);
    bool on_mouse_wheel(int delta);
    bool on_keydown(UINT vk, bool ctrl, bool shift, bool alt, AppConfig& config, ProfileStore& profiles, const SettingsCallbacks& cb);
    bool on_char(wchar_t ch, AppConfig& config, ProfileStore& profiles, const SettingsCallbacks& cb);
    [[nodiscard]] bool is_recording_hotkey() const noexcept { return !recording_hotkey_key_.empty(); }

private:
    enum class HitKind : uint8_t {
        Category,
        FocusInput,
        ToggleBool,
        CycleEnum,
        StepNumber,
        ApplyTheme,
        ProfileConnect,
        ProfileEdit,
        ProfileDelete,
        LaunchPowerShell,
        LaunchCmd,
        NewProfile,
        ImportOpenSsh,
        EditorBack,
        EditorBrowseKey,
        EditorSave,
        EditorSaveAndConnect,
        EditorCycleAuth,
        EditorCycleJumpHost,
        EditorToggleStrict,
        EditorToggleForwardAgent,
        DropdownOption,
        BrowseBgImage,
        ClearBgImage,
        OpenConfigFile,
        OpenConfigFolder,
        SessionSaveNew,
        SessionLaunch,
        SessionOverwrite,
        SessionToggleDefault,
        SessionDelete,
        HotkeyRecord,
        HotkeyConflictSwap,
        HotkeyConflictUnbindOther,
        HotkeyConflictCancel,
        HotkeyResetDefaults,
        AboutOpenGitHub,
        AboutCopySystemInfo,
    };

    enum class InputId : uint8_t {
        None = 0,
        ProfileSearch,
        SessionName,
        ProfName,
        ProfHost,
        ProfPort,
        ProfUser,
        ProfKeyPath,
        ProfGroup,
        ProfSecret,
        FontFamily,
        BgImagePath,
        NumFontSize,
        NumLineHeight,
        NumPadding,
        NumBackdropBlur,
        NumWinOpacity,
        NumScrollback,
        NumKeepalive,
        NumTimeout,
        NumBgOpacity,
        NumBgBrightness,
        NumBgBlur,
    };

    struct HitRegion {
        D2D1_RECT_F rect{};
        HitKind kind = HitKind::Category;
        int param = 0;
        std::string str_param;
    };

    void draw_sidebar(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        D2D1_RECT_F sidebar_rc,
        const AppConfig& config);

    void draw_sidebar_icon(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        SettingsCategory cat,
        float cx,
        float cy,
        D2D1_COLOR_F col);

    void draw_profiles_page(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        float x,
        float& y,
        float w,
        const AppConfig& config,
        const ProfileStore& profiles,
        bool caret_on);

    void draw_sessions_page(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        float x,
        float& y,
        float w,
        const AppConfig& config,
        const SessionStore* sessions,
        std::string_view live_workspace_summary,
        bool caret_on);

    void draw_profile_editor(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        float x,
        float& y,
        float w,
        const AppConfig& config,
        const ProfileStore& profiles,
        bool caret_on);

    void draw_appearance_page(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        float x,
        float& y,
        float w,
        const AppConfig& config,
        bool caret_on);

    void draw_terminal_page(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        float x,
        float& y,
        float w,
        const AppConfig& config,
        bool caret_on);

    void draw_ssh_page(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        float x,
        float& y,
        float w,
        const AppConfig& config,
        bool caret_on);

    void draw_hotkeys_page(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        float x,
        float& y,
        float w,
        const AppConfig& config,
        bool caret_on);

    void draw_about_page(
        ID2D1RenderTarget* rt,
        ID2D1SolidColorBrush* brush,
        const SettingsFonts& fonts,
        float x,
        float& y,
        float w,
        const AppConfig& config);

    // Reusable modern Direct2D controls
    void draw_section_header(
        ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
        float x, float& y, float w, std::wstring_view title, const AppConfig& cfg);

    void draw_toggle_row(
        ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
        float x, float& y, float w, std::wstring_view title, std::wstring_view subtitle,
        bool on, int toggle_id, const AppConfig& cfg);

    void draw_pill_row(
        ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
        float x, float& y, float w, std::wstring_view title, std::wstring_view subtitle,
        std::wstring_view value, int enum_id, const AppConfig& cfg);

    void draw_stepper_row(
        ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
        float x, float& y, float w, std::wstring_view title, std::wstring_view subtitle,
        std::wstring_view value, InputId input_id, int step_id_dec, int step_id_inc,
        bool caret_on, const AppConfig& cfg);

    void draw_input_box(
        ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
        D2D1_RECT_F rc, InputId id, std::string_view text, std::wstring_view placeholder,
        bool masked, bool caret_on, const AppConfig& cfg);

    void draw_button(
        ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
        D2D1_RECT_F rc, std::wstring_view label, bool primary, bool danger,
        HitKind kind, int param, std::string str_param, const AppConfig& cfg);

    void draw_dropdown_popup(
        ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
        D2D1_RECT_F bounds, const AppConfig& cfg);

    void open_dropdown_for(int dropdown_id, D2D1_RECT_F anchor, const AppConfig& config, const ProfileStore* profiles = nullptr);
    void apply_dropdown_selection(int dropdown_id, int option_idx, AppConfig& config, const SettingsCallbacks& cb);

    struct OpenDropdown {
        bool open = false;
        int dropdown_id = 0;
        D2D1_RECT_F anchor{};
        int selected_index = 0;
        std::vector<std::wstring> options;
        std::vector<std::string> str_values;
    };

    static bool is_numeric_input(InputId id) noexcept;
    static bool is_float_input(InputId id) noexcept;
    void begin_numeric_edit(InputId id, const AppConfig& config);
    void commit_numeric_edit(AppConfig& config, const SettingsCallbacks& cb);

    std::string* active_plain_input(AppConfig& config) noexcept;
    void begin_edit_profile(const SshProfile& p);
    void clear_editor();
    bool commit_editor(ProfileStore& profiles, SshProfile* saved_out = nullptr);
    void clear_toast() noexcept { toast_msg_.clear(); toast_set_tick_ = 0; }
    [[nodiscard]] float current_toast_alpha() noexcept;

    SettingsCategory category_ = SettingsCategory::Profiles;
    float scroll_y_ = 0.0f;
    float max_scroll_y_ = 0.0f;
    float hover_x_ = -1.0f;
    float hover_y_ = -1.0f;
    InputId focused_input_ = InputId::None;

    // Profile list & inline editor state
    std::string search_query_;
    bool editing_profile_ = false;
    std::string ed_id_;
    std::string ed_name_;
    std::string ed_host_;
    std::string ed_port_ = "22";
    std::string ed_user_;
    AuthMethod ed_auth_ = AuthMethod::Auto;
    std::string ed_key_path_;
    std::string ed_group_;
    bool ed_strict_ = true;
    bool ed_forward_agent_ = false;
    std::string ed_jump_host_;
    bool ed_has_saved_secret_ = false;
    SecureString ed_secret_;
    std::string toast_msg_;
    uint64_t toast_set_tick_ = 0;
    std::string session_name_input_;
    bool startup_chooser_ = false;
    std::string num_edit_buf_;
    bool num_replace_on_type_ = false;
    OpenDropdown dropdown_{};

    // Interactive hotkey recorder & smart conflict resolution state
    struct HotkeyConflict {
        bool active = false;
        std::string target_key;
        std::string target_label;
        std::string conflict_key;
        std::string conflict_label;
        std::string new_chord;
        std::string old_chord;
    };
    std::string recording_hotkey_key_;
    std::string hotkey_status_msg_;
    bool hotkey_status_is_warn_ = false;
    HotkeyConflict hotkey_conflict_{};

    std::vector<HitRegion> hits_;
};

} // namespace zt::ui
