#include "ui/settings_view.hpp"
#include "ui/input.hpp"
#include "core/utf8.hpp"
#include "core/version.hpp"
#include "crypto/cng.hpp"
#include "pty/conpty_session.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>

namespace zt::ui {

namespace {

constexpr float kSidebarWidth = 225.0f;
constexpr float kContentMaxWidth = 760.0f;

D2D1_COLOR_F to_d2d(Color c, float alpha = 1.0f) noexcept {
    return D2D1::ColorF(
        static_cast<float>(c.r) / 255.0f,
        static_cast<float>(c.g) / 255.0f,
        static_cast<float>(c.b) / 255.0f,
        (static_cast<float>(c.a) / 255.0f) * alpha);
}

bool pt_in_rect(float x, float y, D2D1_RECT_F r) noexcept {
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
}

void draw_centered_text(
    ID2D1RenderTarget* rt,
    std::wstring_view text,
    IDWriteTextFormat* fmt,
    D2D1_RECT_F rc,
    ID2D1SolidColorBrush* brush) {
    if (!fmt || text.empty()) return;
    const auto prev = fmt->GetTextAlignment();
    fmt->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    rt->DrawTextW(text.data(), static_cast<UINT32>(text.size()), fmt, rc, brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    fmt->SetTextAlignment(prev);
}

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

struct ThemePreset {
    const wchar_t* name;
    ColorPalette palette;
};

const std::array<ThemePreset, 6>& theme_presets() {
    static const std::array<ThemePreset, 6> kThemes = {{
        {
            L"GitHub Dark",
            ColorPalette{
                {0x0D, 0x11, 0x17, 0xFF}, {0xE6, 0xED, 0xF3, 0xFF}, {0x58, 0xA6, 0xFF, 0xFF},
                {0x26, 0x4F, 0x78, 0xFF}, {0x16, 0x1B, 0x22, 0xFF}, {0x0D, 0x11, 0x17, 0xFF},
                {0xE6, 0xED, 0xF3, 0xFF}, {0x8B, 0x94, 0x9E, 0xFF}, {0x58, 0xA6, 0xFF, 0xFF},
                {{
                    {0x48,0x4F,0x58,0xFF}, {0xFF,0x7B,0x72,0xFF}, {0x3F,0xB9,0x50,0xFF}, {0xD2,0x99,0x22,0xFF},
                    {0x58,0xA6,0xFF,0xFF}, {0xBC,0x8C,0xFF,0xFF}, {0x39,0xC5,0xCF,0xFF}, {0xB1,0xBA,0xC4,0xFF},
                    {0x6E,0x76,0x81,0xFF}, {0xFF,0xA1,0x98,0xFF}, {0x56,0xD3,0x64,0xFF}, {0xE3,0xB3,0x41,0xFF},
                    {0x79,0xC0,0xFF,0xFF}, {0xD2,0xA8,0xFF,0xFF}, {0x56,0xD4,0xDD,0xFF}, {0xF0,0xF6,0xFC,0xFF},
                }}
            }
        },
        {
            L"Tokyo Night",
            ColorPalette{
                {0x1A, 0x1B, 0x26, 0xFF}, {0xC0, 0xCA, 0xF5, 0xFF}, {0x7A, 0xA2, 0xF7, 0xFF},
                {0x28, 0x34, 0x57, 0xFF}, {0x16, 0x16, 0x1E, 0xFF}, {0x1A, 0x1B, 0x26, 0xFF},
                {0xC0, 0xCA, 0xF5, 0xFF}, {0x56, 0x5F, 0x89, 0xFF}, {0x7A, 0xA2, 0xF7, 0xFF},
                {{
                    {0x15,0x16,0x1E,0xFF}, {0xF7,0x76,0x8E,0xFF}, {0x9E,0xCE,0x6A,0xFF}, {0xE0,0xAF,0x68,0xFF},
                    {0x7A,0xA2,0xF7,0xFF}, {0xBB,0x9A,0xF7,0xFF}, {0x7D,0xCF,0xFF,0xFF}, {0xA9,0xB1,0xD6,0xFF},
                    {0x41,0x48,0x68,0xFF}, {0xF7,0x76,0x8E,0xFF}, {0x9E,0xCE,0x6A,0xFF}, {0xE0,0xAF,0x68,0xFF},
                    {0x7A,0xA2,0xF7,0xFF}, {0xBB,0x9A,0xF7,0xFF}, {0x7D,0xCF,0xFF,0xFF}, {0xC0,0xCA,0xF5,0xFF},
                }}
            }
        },
        {
            L"Catppuccin Mocha",
            ColorPalette{
                {0x1E, 0x1E, 0x2E, 0xFF}, {0xCD, 0xD6, 0xF4, 0xFF}, {0xF5, 0xE0, 0xDC, 0xFF},
                {0x45, 0x47, 0x5A, 0xFF}, {0x18, 0x18, 0x25, 0xFF}, {0x1E, 0x1E, 0x2E, 0xFF},
                {0xCD, 0xD6, 0xF4, 0xFF}, {0x7F, 0x84, 0x9C, 0xFF}, {0x89, 0xB4, 0xFA, 0xFF},
                {{
                    {0x45,0x47,0x5A,0xFF}, {0xF3,0x8B,0xA8,0xFF}, {0xA6,0xE3,0xA1,0xFF}, {0xF9,0xE2,0xAF,0xFF},
                    {0x89,0xB4,0xFA,0xFF}, {0xF5,0xC2,0xE7,0xFF}, {0x94,0xE2,0xD5,0xFF}, {0xBA,0xC2,0xDE,0xFF},
                    {0x58,0x5B,0x70,0xFF}, {0xF3,0x8B,0xA8,0xFF}, {0xA6,0xE3,0xA1,0xFF}, {0xF9,0xE2,0xAF,0xFF},
                    {0x89,0xB4,0xFA,0xFF}, {0xF5,0xC2,0xE7,0xFF}, {0x94,0xE2,0xD5,0xFF}, {0xA6,0xAD,0xC8,0xFF},
                }}
            }
        },
        {
            L"Nord",
            ColorPalette{
                {0x2E, 0x34, 0x40, 0xFF}, {0xD8, 0xDE, 0xE9, 0xFF}, {0x88, 0xC0, 0xD0, 0xFF},
                {0x43, 0x4C, 0x5E, 0xFF}, {0x24, 0x29, 0x33, 0xFF}, {0x2E, 0x34, 0x40, 0xFF},
                {0xEC, 0xEF, 0xF4, 0xFF}, {0x81, 0xA1, 0xC1, 0xFF}, {0x88, 0xC0, 0xD0, 0xFF},
                {{
                    {0x3B,0x42,0x52,0xFF}, {0xBF,0x61,0x6A,0xFF}, {0xA3,0xBE,0x8C,0xFF}, {0xEB,0xCB,0x8B,0xFF},
                    {0x81,0xA1,0xC1,0xFF}, {0xB4,0x8E,0xAD,0xFF}, {0x88,0xC0,0xD0,0xFF}, {0xE5,0xE9,0xF0,0xFF},
                    {0x4C,0x56,0x6A,0xFF}, {0xBF,0x61,0x6A,0xFF}, {0xA3,0xBE,0x8C,0xFF}, {0xEB,0xCB,0x8B,0xFF},
                    {0x81,0xA1,0xC1,0xFF}, {0xB4,0x8E,0xAD,0xFF}, {0x8F,0xBC,0xBB,0xFF}, {0xEC,0xEF,0xF4,0xFF},
                }}
            }
        },
        {
            L"Dracula",
            ColorPalette{
                {0x28, 0x2A, 0x36, 0xFF}, {0xF8, 0xF8, 0xF2, 0xFF}, {0xBD, 0x93, 0xF9, 0xFF},
                {0x44, 0x47, 0x5A, 0xFF}, {0x21, 0x22, 0x2C, 0xFF}, {0x28, 0x2A, 0x36, 0xFF},
                {0xF8, 0xF8, 0xF2, 0xFF}, {0x62, 0x72, 0xA4, 0xFF}, {0xBD, 0x93, 0xF9, 0xFF},
                {{
                    {0x21,0x22,0x2C,0xFF}, {0xFF,0x55,0x55,0xFF}, {0x50,0xFA,0x7B,0xFF}, {0xF1,0xFA,0x8C,0xFF},
                    {0xBD,0x93,0xF9,0xFF}, {0xFF,0x79,0xC6,0xFF}, {0x8B,0xE9,0xFD,0xFF}, {0xF8,0xF8,0xF2,0xFF},
                    {0x62,0x72,0xA4,0xFF}, {0xFF,0x6E,0x6E,0xFF}, {0x69,0xFF,0x94,0xFF}, {0xFF,0xFF,0xA5,0xFF},
                    {0xD6,0xAC,0xFF,0xFF}, {0xFF,0x92,0xDF,0xFF}, {0xA4,0xFF,0xFF,0xFF}, {0xFF,0xFF,0xFF,0xFF},
                }}
            }
        },
        {
            L"Midnight OLED",
            ColorPalette{
                {0x07, 0x09, 0x0D, 0xFF}, {0xE8, 0xEE, 0xF5, 0xFF}, {0x4C, 0x9A, 0xFF, 0xFF},
                {0x1D, 0x3D, 0x66, 0xFF}, {0x0F, 0x13, 0x1A, 0xFF}, {0x07, 0x09, 0x0D, 0xFF},
                {0xE8, 0xEE, 0xF5, 0xFF}, {0x7B, 0x84, 0x94, 0xFF}, {0x4C, 0x9A, 0xFF, 0xFF},
                {{
                    {0x3A,0x41,0x4C,0xFF}, {0xFF,0x6B,0x6B,0xFF}, {0x3D,0xD6,0x8C,0xFF}, {0xF5,0xB8,0x41,0xFF},
                    {0x4C,0x9A,0xFF,0xFF}, {0xC7,0x8B,0xFF,0xFF}, {0x38,0xD2,0xDC,0xFF}, {0xC5,0xCE,0xD8,0xFF},
                    {0x5A,0x63,0x72,0xFF}, {0xFF,0x94,0x94,0xFF}, {0x6A,0xE6,0xA8,0xFF}, {0xFF,0xCF,0x6E,0xFF},
                    {0x7C,0xB6,0xFF,0xFF}, {0xDB,0xB0,0xFF,0xFF}, {0x69,0xE3,0xEB,0xFF}, {0xFF,0xFF,0xFF,0xFF},
                }}
            }
        },
    }};
    return kThemes;
}

const wchar_t* auth_method_display(AuthMethod m) noexcept {
    switch (m) {
    case AuthMethod::Auto:      return L"Auto (Key -> Agent -> Password)";
    case AuthMethod::Agent:     return L"SSH Agent (OpenSSH / Pageant)";
    case AuthMethod::PublicKey: return L"Private Key File (Ed25519 / RSA / ECDSA)";
    case AuthMethod::Password:  return L"Password / Keyboard-Interactive";
    default:                    return L"Auto";
    }
}

const wchar_t* backdrop_display(BackdropStyle b) noexcept {
    switch (b) {
    case BackdropStyle::Blur: return L"Clear (Blur)";
    case BackdropStyle::None:
    default:                  return L"Clear (No Blur)";
    }
}

const wchar_t* cursor_display(CursorStyle s) noexcept {
    switch (s) {
    case CursorStyle::Block:     return L"Block";
    case CursorStyle::Beam:      return L"Beam (Bar)";
    case CursorStyle::Underline: return L"Underline";
    default:                     return L"Block";
    }
}

const wchar_t* bg_fit_display(BackgroundFit f) noexcept {
    switch (f) {
    case BackgroundFit::Contain: return L"Contain (Fit)";
    case BackgroundFit::Stretch: return L"Stretch";
    case BackgroundFit::Cover:
    default:                     return L"Cover (Fill)";
    }
}

// Toggle / Enum / Stepper IDs
constexpr int kToggleCursorBlink = 1;
constexpr int kToggleCopyOnSelect = 2;
constexpr int kToggleStrictHostKey = 3;
constexpr int kToggleAllowOsc52 = 4;
constexpr int kToggleAutoRestoreSession = 5;
constexpr int kToggleScrollOnPaste = 6;
constexpr int kToggleTransparentBg = 7;
constexpr int kToggleMuteBell = 8;

constexpr int kEnumBackdrop = 1;
constexpr int kEnumCursorStyle = 2;
constexpr int kEnumTermType = 3;
constexpr int kEnumAuthMethod = 4;
constexpr int kEnumBgFit = 5;
constexpr int kEnumJumpHost = 6;

constexpr int kStepFontSizeDec = 10, kStepFontSizeInc = 11;
constexpr int kStepLineHeightDec = 12, kStepLineHeightInc = 13;
constexpr int kStepPaddingDec = 14, kStepPaddingInc = 15;
constexpr int kStepScrollbackDec = 16, kStepScrollbackInc = 17;
constexpr int kStepKeepaliveDec = 18, kStepKeepaliveInc = 19;
constexpr int kStepTimeoutDec = 20, kStepTimeoutInc = 21;
constexpr int kStepBgOpacityDec = 22, kStepBgOpacityInc = 23;
constexpr int kStepBgBrightnessDec = 24, kStepBgBrightnessInc = 25;
constexpr int kStepBgBlurDec = 26, kStepBgBlurInc = 27;
constexpr int kStepWinOpacityDec = 28, kStepWinOpacityInc = 29;
constexpr int kStepBackdropBlurDec = 30, kStepBackdropBlurInc = 31;

struct HotkeyRowDef {
    const char* key;
    const wchar_t* desc_w;
    const char* short_name;
};

constexpr HotkeyRowDef kHotkeyRows[] = {
    {"new_profile_dialog", L"Open Profiles & Connections",       "Open Profiles & Connections"},
    {"open_settings",      L"Open Settings Tab",                 "Open Settings Tab"},
    {"duplicate_tab",      L"Duplicate Active Session (New Tab)","Duplicate Active Session"},
    {"split_right",        L"Split Pane Right (Clone Session)",  "Split Pane Right"},
    {"split_down",         L"Split Pane Down (Clone Session)",   "Split Pane Down"},
    {"new_window",         L"Open New Window",                   "Open New Window"},
    {"copy",               L"Copy selection to clipboard",       "Copy selection"},
    {"paste",              L"Paste from clipboard",              "Paste from clipboard"},
    {"close_tab",          L"Close active pane / tab",           "Close active pane / tab"},
    {"next_tab",           L"Switch to next tab",                "Switch to next tab"},
    {"prev_tab",           L"Switch to previous tab",            "Switch to previous tab"},
    {"reload_config",      L"Reload config.toml",                "Reload config.toml"},
    {"font_increase",      L"Increase font size",                "Increase font size"},
    {"font_decrease",      L"Decrease font size",                "Decrease font size"},
    {"font_reset",         L"Reset font size",                   "Reset font size"},
};

std::string hotkey_short_label(std::string_view key) {
    for (const auto& r : kHotkeyRows) {
        if (key == r.key) return r.short_name;
    }
    return std::string(key);
}

const std::string& runtime_os_description() {
    static const std::string kDesc = []() {
        std::string arch = "x64";
#if defined(_M_ARM64)
        arch = "ARM64";
#elif defined(_M_IX86)
        arch = "x86";
#endif
        using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
        if (HMODULE ntdll = GetModuleHandleW(L"ntdll.dll")) {
            auto fn = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"));
            if (fn) {
                OSVERSIONINFOW vi{};
                vi.dwOSVersionInfoSize = sizeof(vi);
                if (fn(&vi) == 0) {
                    const char* os_name = "Windows";
                    if (vi.dwMajorVersion >= 10 && vi.dwBuildNumber >= 22000) {
                        os_name = "Windows 11";
                    } else if (vi.dwMajorVersion >= 10) {
                        os_name = "Windows 10";
                    }
                    return std::string(os_name) + " (Build " + std::to_string(vi.dwBuildNumber) + ") · " + arch;
                }
            }
        }
        return std::string("Windows · ") + arch;
    }();
    return kDesc;
}

const std::string& runtime_build_description() {
    static const std::string kBuild = []() {
        std::string out =
#ifdef _DEBUG
            "Debug";
#else
            "Release";
#endif
#ifdef _MSC_VER
        const int major = _MSC_VER / 100;
        const int minor = _MSC_VER % 100;
        char buf[32]{};
        std::snprintf(buf, sizeof(buf), " · MSVC %d.%02d · C++20", major, minor);
        out += buf;
#else
        out += " · C++20";
#endif
        out += " · ";
        out += __DATE__;
        return out;
    }();
    return kBuild;
}

std::string build_system_info_clipboard_text() {
    std::string out;
    out += "ZeroTerm v";
    out += kAppVersionFull;
    out += " (";
    out += kSshClientBanner;
    out += ")\n";
    out += "OS:       " + runtime_os_description() + "\n";
    out += "Build:    " + runtime_build_description() + "\n";
    out += "Renderer: Direct2D 1.1 / DirectWrite / Windows.UI.Composition\n";
    out += "Crypto:   Windows CNG / RFC 7748 / RFC 8032 / RFC 8439\n";
    out += "Config:   " + wide_to_utf8(ConfigManager::config_path().wstring()) + "\n";
    return out;
}

} // namespace

SettingsView::~SettingsView() {
    ed_secret_.wipe();
}

void SettingsView::set_category(SettingsCategory cat) noexcept {
    if (category_ != cat) {
        category_ = cat;
        scroll_y_ = 0.0f;
        focused_input_ = InputId::None;
        dropdown_.open = false;
        toast_msg_.clear();
        recording_hotkey_key_.clear();
        hotkey_conflict_ = {};
        hotkey_status_msg_.clear();
        if (cat != SettingsCategory::Profiles) {
            editing_profile_ = false;
        }
    }
}

void SettingsView::open_new_profile_editor() {
    category_ = SettingsCategory::Profiles;
    scroll_y_ = 0.0f;
    clear_editor();
    editing_profile_ = true;
    focused_input_ = InputId::ProfHost;
}

void SettingsView::set_toast(std::string msg) {
    toast_msg_ = std::move(msg);
    toast_set_tick_ = toast_msg_.empty() ? 0 : GetTickCount64();
}

float SettingsView::current_toast_alpha() noexcept {
    if (toast_msg_.empty()) return 0.0f;
    constexpr uint64_t kHoldMs = 3000;
    constexpr uint64_t kFadeMs = 800;
    const uint64_t elapsed = (toast_set_tick_ > 0) ? (GetTickCount64() - toast_set_tick_) : 0;
    if (elapsed >= kHoldMs + kFadeMs) {
        clear_toast();
        return 0.0f;
    }
    if (elapsed > kHoldMs) {
        return 1.0f - static_cast<float>(elapsed - kHoldMs) / static_cast<float>(kFadeMs);
    }
    return 1.0f;
}

void SettingsView::clear_editor() {
    ed_id_.clear();
    ed_name_.clear();
    ed_host_.clear();
    ed_port_ = "22";
    ed_user_.clear();
    ed_auth_ = AuthMethod::Auto;
    ed_key_path_.clear();
    ed_group_.clear();
    ed_strict_ = true;
    ed_forward_agent_ = false;
    ed_jump_host_.clear();
    ed_has_saved_secret_ = false;
    ed_secret_.wipe();
    toast_msg_.clear();
}

void SettingsView::begin_edit_profile(const SshProfile& p) {
    ed_id_ = p.id;
    ed_name_ = p.name;
    ed_host_ = p.host;
    ed_port_ = std::to_string(p.port);
    ed_user_ = p.username;
    ed_auth_ = p.auth_method;
    ed_key_path_ = p.key_path;
    ed_group_ = p.group;
    ed_strict_ = p.strict_host_key;
    ed_forward_agent_ = p.forward_agent;
    ed_jump_host_ = p.jump_host;
    ed_has_saved_secret_ = p.has_saved_password || p.has_saved_passphrase;
    ed_secret_.wipe();
    editing_profile_ = true;
    focused_input_ = InputId::ProfName;
    scroll_y_ = 0.0f;
    toast_msg_.clear();
}

bool SettingsView::commit_editor(ProfileStore& profiles, SshProfile* saved_out) {
    if (ed_host_.empty()) {
        set_toast("Please enter a Host / IP address.");
        return false;
    }
    SshProfile p;
    p.id = ed_id_;
    p.name = ed_name_.empty() ? ed_host_ : ed_name_;
    p.host = ed_host_;
    try {
        p.port = static_cast<uint16_t>(std::clamp(std::stoi(ed_port_), 1, 65535));
    } catch (...) {
        p.port = 22;
    }
    p.username = ed_user_;
    p.auth_method = ed_auth_;
    p.key_path = ed_key_path_;
    p.group = ed_group_;
    p.strict_host_key = ed_strict_;
    p.forward_agent = ed_forward_agent_;
    p.jump_host = ed_jump_host_;

    std::optional<SecureString> pw_opt, pp_opt;
    if (!ed_secret_.empty()) {
        if (p.auth_method == AuthMethod::PublicKey) pp_opt = ed_secret_.clone();
        else pw_opt = ed_secret_.clone();
    }
    ed_secret_.wipe();

    const SshProfile& saved = profiles.upsert(std::move(p), pw_opt, pp_opt);
    std::string err;
    (void)profiles.save(&err);
    if (saved_out) *saved_out = saved;
    ed_id_ = saved.id;
    editing_profile_ = false;
    focused_input_ = InputId::None;
    set_toast("Profile saved.");
    return true;
}

void SettingsView::draw_sidebar_icon(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    SettingsCategory cat,
    float cx,
    float cy,
    D2D1_COLOR_F col) {
    brush->SetColor(col);
    switch (cat) {
    case SettingsCategory::Profiles:
        // Server / connection node icon
        rt->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(cx - 7, cy - 6, cx + 7, cy - 1), 1.5f, 1.5f), brush, 1.3f);
        rt->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(cx - 7, cy + 1, cx + 7, cy + 6), 1.5f, 1.5f), brush, 1.3f);
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx - 4, cy - 3.5f), 1.0f, 1.0f), brush);
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx - 4, cy + 3.5f), 1.0f, 1.0f), brush);
        break;
    case SettingsCategory::Sessions:
        // Layered workspace / saved panes icon
        rt->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(cx - 7, cy - 5.5f, cx + 7, cy + 5.5f), 1.6f, 1.6f), brush, 1.3f);
        rt->DrawLine(D2D1::Point2F(cx - 7, cy - 2.0f), D2D1::Point2F(cx + 7, cy - 2.0f), brush, 1.1f);
        rt->DrawLine(D2D1::Point2F(cx, cy - 2.0f), D2D1::Point2F(cx, cy + 5.5f), brush, 1.1f);
        break;
    case SettingsCategory::Appearance:
        // Palette / swatch circle icon
        rt->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), 6.5f, 6.5f), brush, 1.3f);
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx - 2.5f, cy - 2.0f), 1.3f, 1.3f), brush);
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx + 2.5f, cy - 1.5f), 1.3f, 1.3f), brush);
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy + 2.8f), 1.3f, 1.3f), brush);
        break;
    case SettingsCategory::Terminal:
        // ">_" terminal prompt icon
        rt->DrawLine(D2D1::Point2F(cx - 6, cy - 4), D2D1::Point2F(cx - 1, cy), brush, 1.5f);
        rt->DrawLine(D2D1::Point2F(cx - 6, cy + 4), D2D1::Point2F(cx - 1, cy), brush, 1.5f);
        rt->DrawLine(D2D1::Point2F(cx + 1, cy + 4), D2D1::Point2F(cx + 7, cy + 4), brush, 1.5f);
        break;
    case SettingsCategory::SshSecurity:
        // Padlock / security icon
        rt->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(cx - 5.5f, cy - 1, cx + 5.5f, cy + 6.5f), 1.5f, 1.5f), brush, 1.3f);
        rt->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(cx - 3.2f, cy - 6.5f, cx + 3.2f, cy + 1), 3.0f, 3.0f), brush, 1.3f);
        break;
    case SettingsCategory::Hotkeys:
        // Keyboard icon
        rt->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(cx - 7.5f, cy - 4.5f, cx + 7.5f, cy + 4.5f), 1.5f, 1.5f), brush, 1.3f);
        rt->DrawLine(D2D1::Point2F(cx - 4.5f, cy - 1.2f), D2D1::Point2F(cx + 4.5f, cy - 1.2f), brush, 1.2f);
        rt->DrawLine(D2D1::Point2F(cx - 3.5f, cy + 2.0f), D2D1::Point2F(cx + 3.5f, cy + 2.0f), brush, 1.2f);
        break;
    case SettingsCategory::About:
        // Circled info "i" icon
        rt->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), 6.8f, 6.8f), brush, 1.3f);
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy - 2.7f), 1.05f, 1.05f), brush);
        rt->DrawLine(D2D1::Point2F(cx, cy - 0.3f), D2D1::Point2F(cx, cy + 3.6f), brush, 1.5f);
        break;
    }
}

void SettingsView::draw_sidebar(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    const SettingsFonts& fonts,
    D2D1_RECT_F sidebar_rc,
    const AppConfig& config) {
    // Subtle translucent/elevated sidebar background (harmonizes with OS backdrop or wallpaper)
    float sb_alpha = 0.96f;
    if (config.transparent_background) {
        sb_alpha = std::clamp(config.opacity * 0.55f + 0.22f, 0.22f, 0.80f);
    } else if (!config.background_image.empty()) {
        sb_alpha = 0.72f;
    }
    brush->SetColor(to_d2d(config.colors.tab_bar_bg, sb_alpha));
    rt->FillRectangle(sidebar_rc, brush);

    // 1px vertical divider
    brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.07f));
    rt->FillRectangle(D2D1::RectF(sidebar_rc.right - 1.0f, sidebar_rc.top, sidebar_rc.right, sidebar_rc.bottom), brush);

    struct NavItem {
        SettingsCategory cat;
        const wchar_t* label;
    };
    static constexpr NavItem kItems[] = {
        {SettingsCategory::Profiles,    L"Profiles & connections"},
        {SettingsCategory::Sessions,    L"Sessions"},
        {SettingsCategory::Appearance,  L"Appearance"},
        {SettingsCategory::Terminal,    L"Terminal"},
        {SettingsCategory::SshSecurity, L"SSH & Security"},
        {SettingsCategory::Hotkeys,     L"Hotkeys"},
        {SettingsCategory::About,       L"About"},
    };

    float y = sidebar_rc.top + 18.0f;
    for (const auto& item : kItems) {
        const D2D1_RECT_F row_rc = D2D1::RectF(sidebar_rc.left + 12.0f, y, sidebar_rc.right - 12.0f, y + 36.0f);
        const bool active = (category_ == item.cat);
        const bool hovered = pt_in_rect(hover_x_, hover_y_, row_rc);

        if (active) {
            brush->SetColor(to_d2d(config.colors.accent));
            rt->FillRoundedRectangle(D2D1::RoundedRect(row_rc, 6.0f, 6.0f), brush);
        } else if (hovered) {
            brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.06f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(row_rc, 6.0f, 6.0f), brush);
        }

        const D2D1_COLOR_F fg = active
            ? D2D1::ColorF(0.05f, 0.07f, 0.10f, 1.0f)
            : (hovered ? to_d2d(config.colors.foreground) : to_d2d(config.colors.tab_inactive_fg));

        draw_sidebar_icon(rt, brush, item.cat, row_rc.left + 18.0f, (row_rc.top + row_rc.bottom) * 0.5f, fg);

        brush->SetColor(fg);
        rt->DrawTextW(
            item.label, static_cast<UINT32>(std::wcslen(item.label)),
            active ? fonts.body_bold : fonts.body,
            D2D1::RectF(row_rc.left + 36.0f, row_rc.top, row_rc.right - 8.0f, row_rc.bottom),
            brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        hits_.push_back({row_rc, HitKind::Category, static_cast<int>(item.cat), {}});
        y += 42.0f;
    }

    // Bottom version caption (clickable shortcut to About)
    const D2D1_RECT_F ver_rc = D2D1::RectF(sidebar_rc.left + 12.0f, sidebar_rc.bottom - 36.0f, sidebar_rc.right - 12.0f, sidebar_rc.bottom - 10.0f);
    const bool ver_hov = pt_in_rect(hover_x_, hover_y_, ver_rc);
    if (ver_hov) {
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.05f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(ver_rc, 5.0f, 5.0f), brush);
    }
    brush->SetColor(ver_hov ? to_d2d(config.colors.foreground, 0.9f) : to_d2d(config.colors.tab_inactive_fg, 0.65f));
    const std::wstring ver = std::wstring(L"ZeroTerm v") + kAppVersionW;
    rt->DrawTextW(
        ver.c_str(), static_cast<UINT32>(ver.size()), fonts.sub,
        D2D1::RectF(ver_rc.left + 6.0f, ver_rc.top, ver_rc.right - 6.0f, ver_rc.bottom),
        brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    hits_.push_back({ver_rc, HitKind::Category, static_cast<int>(SettingsCategory::About), {}});
}

void SettingsView::draw_section_header(
    ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
    float x, float& y, float w, std::wstring_view title, const AppConfig& cfg) {
    brush->SetColor(to_d2d(cfg.colors.foreground));
    rt->DrawTextW(
        title.data(), static_cast<UINT32>(title.size()), fonts.heading,
        D2D1::RectF(x, y, x + w, y + 32.0f), brush);
    y += 42.0f;
}

void SettingsView::draw_toggle_row(
    ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
    float x, float& y, float w, std::wstring_view title, std::wstring_view subtitle,
    bool on, int toggle_id, const AppConfig& cfg) {
    const float row_h = 56.0f;
    brush->SetColor(to_d2d(cfg.colors.foreground));
    rt->DrawTextW(title.data(), static_cast<UINT32>(title.size()), fonts.body_bold,
                  D2D1::RectF(x, y + 4.0f, x + w - 70.0f, y + 26.0f), brush);
    brush->SetColor(to_d2d(cfg.colors.tab_inactive_fg));
    rt->DrawTextW(subtitle.data(), static_cast<UINT32>(subtitle.size()), fonts.sub,
                  D2D1::RectF(x, y + 26.0f, x + w - 70.0f, y + 48.0f), brush);

    // Tabby-style pill switch (44x24)
    const D2D1_RECT_F sw = D2D1::RectF(x + w - 44.0f, y + 14.0f, x + w, y + 38.0f);
    if (on) {
        brush->SetColor(to_d2d(cfg.colors.accent));
        rt->FillRoundedRectangle(D2D1::RoundedRect(sw, 12.0f, 12.0f), brush);
    } else {
        brush->SetColor(D2D1::ColorF(0.05f, 0.06f, 0.08f, 0.95f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(sw, 12.0f, 12.0f), brush);
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.22f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(sw, 12.0f, 12.0f), brush, 1.2f);
    }
    const float thumb_x = on ? (sw.right - 12.0f) : (sw.left + 12.0f);
    brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.96f));
    rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(thumb_x, (sw.top + sw.bottom) * 0.5f), 8.5f, 8.5f), brush);

    hits_.push_back({sw, HitKind::ToggleBool, toggle_id, {}});

    // Subtle row divider
    brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.05f));
    rt->FillRectangle(D2D1::RectF(x, y + row_h - 1.0f, x + w, y + row_h), brush);
    y += row_h + 6.0f;
}

void SettingsView::draw_pill_row(
    ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
    float x, float& y, float w, std::wstring_view title, std::wstring_view subtitle,
    std::wstring_view value, int enum_id, const AppConfig& cfg) {
    const float row_h = 56.0f;
    const float ctrl_w = 210.0f;

    brush->SetColor(to_d2d(cfg.colors.foreground));
    rt->DrawTextW(title.data(), static_cast<UINT32>(title.size()), fonts.body_bold,
                  D2D1::RectF(x, y + 4.0f, x + w - ctrl_w - 16.0f, y + 26.0f), brush);
    brush->SetColor(to_d2d(cfg.colors.tab_inactive_fg));
    rt->DrawTextW(subtitle.data(), static_cast<UINT32>(subtitle.size()), fonts.sub,
                  D2D1::RectF(x, y + 26.0f, x + w - ctrl_w - 16.0f, y + 48.0f), brush);

    const D2D1_RECT_F pill = D2D1::RectF(x + w - ctrl_w, y + 10.0f, x + w, y + 42.0f);
    const bool is_open = (dropdown_.open && dropdown_.dropdown_id == enum_id);
    const bool hov = pt_in_rect(hover_x_, hover_y_, pill);
    brush->SetColor(D2D1::ColorF(0.04f, 0.05f, 0.07f, 0.95f));
    rt->FillRoundedRectangle(D2D1::RoundedRect(pill, 6.0f, 6.0f), brush);
    brush->SetColor(is_open ? to_d2d(cfg.colors.accent)
                            : (hov ? to_d2d(cfg.colors.accent, 0.8f) : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f)));
    rt->DrawRoundedRectangle(D2D1::RoundedRect(pill, 6.0f, 6.0f), brush, is_open ? 1.5f : 1.0f);

    brush->SetColor(to_d2d(cfg.colors.foreground));
    rt->DrawTextW(value.data(), static_cast<UINT32>(value.size()), fonts.body,
                  D2D1::RectF(pill.left + 12.0f, pill.top, pill.right - 24.0f, pill.bottom),
                  brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

    brush->SetColor(to_d2d(is_open ? cfg.colors.accent : cfg.colors.tab_inactive_fg));
    rt->DrawTextW(is_open ? L"▴" : L"▾", 1, fonts.body, D2D1::RectF(pill.right - 20.0f, pill.top, pill.right - 6.0f, pill.bottom), brush);

    hits_.push_back({pill, HitKind::CycleEnum, enum_id, {}});

    brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.05f));
    rt->FillRectangle(D2D1::RectF(x, y + row_h - 1.0f, x + w, y + row_h), brush);
    y += row_h + 6.0f;
}

void SettingsView::draw_stepper_row(
    ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
    float x, float& y, float w, std::wstring_view title, std::wstring_view subtitle,
    std::wstring_view value, InputId input_id, int step_id_dec, int step_id_inc,
    bool caret_on, const AppConfig& cfg) {
    const float row_h = 56.0f;
    const float ctrl_w = 180.0f;

    brush->SetColor(to_d2d(cfg.colors.foreground));
    rt->DrawTextW(title.data(), static_cast<UINT32>(title.size()), fonts.body_bold,
                  D2D1::RectF(x, y + 4.0f, x + w - ctrl_w - 16.0f, y + 26.0f), brush);
    brush->SetColor(to_d2d(cfg.colors.tab_inactive_fg));
    rt->DrawTextW(subtitle.data(), static_cast<UINT32>(subtitle.size()), fonts.sub,
                  D2D1::RectF(x, y + 26.0f, x + w - ctrl_w - 16.0f, y + 48.0f), brush);

    const float bx = x + w - ctrl_w;
    const D2D1_RECT_F box = D2D1::RectF(bx, y + 10.0f, x + w, y + 42.0f);
    const D2D1_RECT_F dec_rc = D2D1::RectF(box.left, box.top, box.left + 34.0f, box.bottom);
    const D2D1_RECT_F inc_rc = D2D1::RectF(box.right - 34.0f, box.top, box.right, box.bottom);
    const D2D1_RECT_F mid_rc = D2D1::RectF(dec_rc.right, box.top, inc_rc.left, box.bottom);
    const bool focused = (focused_input_ == input_id);
    const bool hov_box = pt_in_rect(hover_x_, hover_y_, box);

    brush->SetColor(D2D1::ColorF(0.04f, 0.05f, 0.07f, 0.95f));
    rt->FillRoundedRectangle(D2D1::RoundedRect(box, 6.0f, 6.0f), brush);
    brush->SetColor(focused ? to_d2d(cfg.colors.accent)
                            : (hov_box ? D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.24f)
                                       : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f)));
    rt->DrawRoundedRectangle(D2D1::RoundedRect(box, 6.0f, 6.0f), brush, focused ? 1.5f : 1.0f);

    if (pt_in_rect(hover_x_, hover_y_, dec_rc)) {
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.08f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(dec_rc, 6.0f, 6.0f), brush);
    }
    if (pt_in_rect(hover_x_, hover_y_, inc_rc)) {
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.08f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(inc_rc, 6.0f, 6.0f), brush);
    }

    if (focused && num_replace_on_type_ && !num_edit_buf_.empty()) {
        brush->SetColor(to_d2d(cfg.colors.selection_bg, 0.8f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(mid_rc.left + 4.0f, mid_rc.top + 4.0f, mid_rc.right - 4.0f, mid_rc.bottom - 4.0f), 3.0f, 3.0f), brush);
    }

    brush->SetColor(to_d2d(cfg.colors.foreground));
    draw_centered_text(rt, L"−", fonts.body_bold, dec_rc, brush);
    draw_centered_text(rt, L"+", fonts.body_bold, inc_rc, brush);

    std::wstring display;
    if (focused) {
        display = utf8_to_wide(num_edit_buf_);
        if (caret_on && !num_replace_on_type_) display.push_back(L'|');
    } else {
        display.assign(value);
    }
    draw_centered_text(rt, display, fonts.mono, D2D1::RectF(mid_rc.left + 2.0f, box.top, mid_rc.right - 2.0f, box.bottom), brush);

    hits_.push_back({mid_rc, HitKind::FocusInput, static_cast<int>(input_id), {}});
    hits_.push_back({dec_rc, HitKind::StepNumber, step_id_dec, {}});
    hits_.push_back({inc_rc, HitKind::StepNumber, step_id_inc, {}});

    brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.05f));
    rt->FillRectangle(D2D1::RectF(x, y + row_h - 1.0f, x + w, y + row_h), brush);
    y += row_h + 6.0f;
}

void SettingsView::draw_input_box(
    ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
    D2D1_RECT_F rc, InputId id, std::string_view text, std::wstring_view placeholder,
    bool masked, bool caret_on, const AppConfig& cfg) {
    const bool focused = (focused_input_ == id);
    const bool hov = pt_in_rect(hover_x_, hover_y_, rc);

    brush->SetColor(D2D1::ColorF(0.04f, 0.05f, 0.07f, 0.96f));
    rt->FillRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush);
    brush->SetColor(focused ? to_d2d(cfg.colors.accent)
                            : (hov ? D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.25f)
                                   : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f)));
    rt->DrawRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush, focused ? 1.5f : 1.0f);

    const D2D1_RECT_F text_rc = D2D1::RectF(rc.left + 10.0f, rc.top, rc.right - 10.0f, rc.bottom);
    if (text.empty() && !focused) {
        brush->SetColor(to_d2d(cfg.colors.tab_inactive_fg, 0.7f));
        rt->DrawTextW(placeholder.data(), static_cast<UINT32>(placeholder.size()), fonts.body,
                      text_rc, brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    } else {
        std::wstring display = masked ? std::wstring(text.size(), L'•') : utf8_to_wide(text);
        if (focused && caret_on) display.push_back(L'|');
        brush->SetColor(to_d2d(cfg.colors.foreground));
        rt->DrawTextW(display.c_str(), static_cast<UINT32>(display.size()), fonts.mono,
                      text_rc, brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }

    hits_.push_back({rc, HitKind::FocusInput, static_cast<int>(id), {}});
}

void SettingsView::draw_button(
    ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
    D2D1_RECT_F rc, std::wstring_view label, bool primary, bool danger,
    HitKind kind, int param, std::string str_param, const AppConfig& cfg) {
    const bool hov = pt_in_rect(hover_x_, hover_y_, rc);
    if (primary) {
        brush->SetColor(to_d2d(cfg.colors.accent, hov ? 1.0f : 0.88f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush);
        brush->SetColor(D2D1::ColorF(0.05f, 0.07f, 0.10f, 1.0f));
    } else if (danger) {
        brush->SetColor(D2D1::ColorF(0.95f, 0.35f, 0.35f, hov ? 0.25f : 0.12f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush);
        brush->SetColor(D2D1::ColorF(1.0f, 0.50f, 0.48f, 0.95f));
    } else {
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, hov ? 0.12f : 0.06f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush);
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush, 1.0f);
        brush->SetColor(to_d2d(cfg.colors.foreground));
    }

    draw_centered_text(
        rt, label, primary ? fonts.body_bold : fonts.body,
        D2D1::RectF(rc.left + 4.0f, rc.top, rc.right - 4.0f, rc.bottom),
        brush);

    hits_.push_back({rc, kind, param, std::move(str_param)});
}

void SettingsView::draw_profiles_page(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    const SettingsFonts& fonts,
    float x,
    float& y,
    float w,
    const AppConfig& config,
    const ProfileStore& profiles,
    bool caret_on) {
    if (editing_profile_) {
        draw_profile_editor(rt, brush, fonts, x, y, w, config, profiles, caret_on);
        return;
    }

    draw_section_header(rt, brush, fonts, x, y, w, L"Local Shells", config);

    // Sleek 2-card side-by-side Local Shells strip (PowerShell 7->5 + Command Prompt)
    {
        static const ShellInfo kPsInfo = ConPtySession::detect_powershell();
        const float gap = 12.0f;
        const float card_w = (w - gap) * 0.5f;
        const float card_h = 64.0f;

        auto draw_shell_card = [&](float cx, const wchar_t* badge, const std::string& title,
                                   const std::string& sub, Color badge_col, HitKind kind) {
            const D2D1_RECT_F rc = D2D1::RectF(cx, y, cx + card_w, y + card_h);
            const bool hov = pt_in_rect(hover_x_, hover_y_, rc);
            brush->SetColor(to_d2d(config.colors.tab_bar_bg, hov ? 1.0f : 0.80f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(rc, 8.0f, 8.0f), brush);
            brush->SetColor(hov ? to_d2d(config.colors.accent, 0.75f) : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.09f));
            rt->DrawRoundedRectangle(D2D1::RoundedRect(rc, 8.0f, 8.0f), brush, 1.0f);

            // Monospace icon badge (PS> / >_)
            const D2D1_RECT_F brc = D2D1::RectF(rc.left + 12.0f, rc.top + 14.0f, rc.left + 52.0f, rc.bottom - 14.0f);
            brush->SetColor(to_d2d(badge_col, 0.18f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(brc, 6.0f, 6.0f), brush);
            brush->SetColor(to_d2d(badge_col));
            rt->DrawRoundedRectangle(D2D1::RoundedRect(brc, 6.0f, 6.0f), brush, 1.0f);
            draw_centered_text(rt, badge, fonts.mono, brc, brush);

            const std::wstring wt = utf8_to_wide(title);
            const std::wstring ws = utf8_to_wide(sub);
            brush->SetColor(to_d2d(config.colors.foreground));
            rt->DrawTextW(wt.c_str(), static_cast<UINT32>(wt.size()), fonts.body_bold,
                          D2D1::RectF(brc.right + 12.0f, rc.top + 10.0f, rc.right - 82.0f, rc.top + 32.0f),
                          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
            brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
            rt->DrawTextW(ws.c_str(), static_cast<UINT32>(ws.size()), fonts.sub,
                          D2D1::RectF(brc.right + 12.0f, rc.top + 32.0f, rc.right - 82.0f, rc.bottom - 8.0f),
                          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

            draw_button(rt, brush, fonts, D2D1::RectF(rc.right - 74.0f, rc.top + 16.0f, rc.right - 12.0f, rc.bottom - 16.0f),
                        L"Open", true, false, kind, 0, {}, config);
            // Clicking anywhere on card also launches
            hits_.push_back({D2D1::RectF(rc.left, rc.top, rc.right - 76.0f, rc.bottom), kind, 0, {}});
        };

        draw_shell_card(x, L"PS>", kPsInfo.display_name,
                        kPsInfo.is_pwsh7 ? "pwsh.exe (ConPTY)" : "powershell.exe (ConPTY)",
                        {0x58, 0xA6, 0xFF, 0xFF}, HitKind::LaunchPowerShell);
        draw_shell_card(x + card_w + gap, L">_", "Command Prompt", "cmd.exe (ConPTY)",
                        {0xB1, 0xBA, 0xC4, 0xFF}, HitKind::LaunchCmd);
        y += card_h + 22.0f;
    }

    draw_section_header(rt, brush, fonts, x, y, w, L"SSH Profiles", config);

    // Top action bar: Search input + New Profile + Import ~/.ssh/config
    const float btn_import_w = 152.0f;
    const float btn_new_w = 118.0f;
    const float search_w = std::max(140.0f, w - btn_import_w - btn_new_w - 20.0f);

    draw_input_box(rt, brush, fonts, D2D1::RectF(x, y, x + search_w, y + 34.0f),
                   InputId::ProfileSearch, search_query_, L"Search profiles...", false, caret_on, config);
    draw_button(rt, brush, fonts, D2D1::RectF(x + search_w + 10.0f, y, x + search_w + 10.0f + btn_new_w, y + 34.0f),
                L"+ New Profile", true, false, HitKind::NewProfile, 0, {}, config);
    draw_button(rt, brush, fonts, D2D1::RectF(x + w - btn_import_w, y, x + w, y + 34.0f),
                L"Import ~/.ssh/config", false, false, HitKind::ImportOpenSsh, 0, {}, config);
    y += 48.0f;

    if (const float t_alpha = current_toast_alpha(); t_alpha > 0.01f) {
        const D2D1_RECT_F tr = D2D1::RectF(x, y, x + w, y + 30.0f);
        brush->SetColor(to_d2d(config.colors.accent, 0.14f * t_alpha));
        rt->FillRoundedRectangle(D2D1::RoundedRect(tr, 6.0f, 6.0f), brush);
        brush->SetColor(to_d2d(config.colors.accent, t_alpha));
        const std::wstring wt = utf8_to_wide(toast_msg_);
        rt->DrawTextW(wt.c_str(), static_cast<UINT32>(wt.size()), fonts.body,
                      D2D1::RectF(tr.left + 12.0f, tr.top, tr.right - 12.0f, tr.bottom), brush);
        y += 40.0f;
    }

    const std::string q_lower = to_lower_ascii(search_query_);
    int shown = 0;

    for (const auto& p : profiles.profiles()) {
        if (!q_lower.empty()) {
            const std::string hay = to_lower_ascii(p.name + " " + p.host + " " + p.username + " " + p.group);
            if (hay.find(q_lower) == std::string::npos) continue;
        }
        ++shown;

        const D2D1_RECT_F card = D2D1::RectF(x, y, x + w, y + 62.0f);
        const bool card_hov = pt_in_rect(hover_x_, hover_y_, card);

        brush->SetColor(to_d2d(config.colors.tab_bar_bg, card_hov ? 1.0f : 0.78f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(card, 8.0f, 8.0f), brush);
        brush->SetColor(card_hov ? to_d2d(config.colors.accent, 0.55f) : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.08f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(card, 8.0f, 8.0f), brush, 1.0f);

        // Left colored accent pill
        Color tag_col = config.colors.accent;
        if (!p.color_tag.empty()) (void)Color::from_hex(p.color_tag, tag_col);
        brush->SetColor(to_d2d(tag_col));
        rt->FillRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(card.left + 6.0f, card.top + 12.0f, card.left + 10.0f, card.bottom - 12.0f), 2.0f, 2.0f), brush);

        std::string title = p.name;
        if (!p.group.empty()) title += "  [" + p.group + "]";
        std::string sub = (p.username.empty() ? "" : (p.username + "@")) + p.host + ":" + std::to_string(p.port);
        sub += "  ·  ";
        sub += auth_method_to_string(p.auth_method);
        if (!p.key_path.empty()) sub += " (" + p.key_path + ")";
        if (p.forward_agent) sub += "  ·  agent-fwd";
        if (!p.jump_host.empty()) {
            const auto* jp = profiles.find_by_id(p.jump_host);
            sub += "  ·  via " + (jp ? jp->name : p.jump_host);
        }

        const float right_btns_w = 196.0f;
        brush->SetColor(to_d2d(config.colors.foreground));
        const std::wstring wt = utf8_to_wide(title);
        rt->DrawTextW(wt.c_str(), static_cast<UINT32>(wt.size()), fonts.body_bold,
                      D2D1::RectF(card.left + 20.0f, card.top + 8.0f, card.right - right_btns_w, card.top + 30.0f),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
        const std::wstring ws = utf8_to_wide(sub);
        rt->DrawTextW(ws.c_str(), static_cast<UINT32>(ws.size()), fonts.sub,
                      D2D1::RectF(card.left + 20.0f, card.top + 31.0f, card.right - right_btns_w, card.bottom - 6.0f),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        // Action buttons (Connect, Edit, Delete)
        const float by0 = card.top + 15.0f;
        const float by1 = card.bottom - 15.0f;
        draw_button(rt, brush, fonts, D2D1::RectF(card.right - 188.0f, by0, card.right - 108.0f, by1),
                    L"Connect", true, false, HitKind::ProfileConnect, 0, p.id, config);
        draw_button(rt, brush, fonts, D2D1::RectF(card.right - 100.0f, by0, card.right - 46.0f, by1),
                    L"Edit", false, false, HitKind::ProfileEdit, 0, p.id, config);
        draw_button(rt, brush, fonts, D2D1::RectF(card.right - 38.0f, by0, card.right - 10.0f, by1),
                    L"×", false, true, HitKind::ProfileDelete, 0, p.id, config);

        // Clicking body of card connects on double-click (recorded below buttons)
        hits_.push_back({D2D1::RectF(card.left, card.top, card.right - right_btns_w, card.bottom),
                         HitKind::ProfileConnect, 1, p.id});

        y += 72.0f;
    }

    if (shown == 0) {
        brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
        const std::wstring empty = profiles.profiles().empty()
            ? L"No saved SSH profiles yet. Click '+ New Profile' or 'Import ~/.ssh/config' to get started."
            : L"No profiles match your search.";
        rt->DrawTextW(empty.c_str(), static_cast<UINT32>(empty.size()), fonts.body,
                      D2D1::RectF(x, y + 12.0f, x + w, y + 48.0f), brush);
        y += 60.0f;
    }
}

void SettingsView::draw_profile_editor(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    const SettingsFonts& fonts,
    float x,
    float& y,
    float w,
    const AppConfig& config,
    const ProfileStore& profiles,
    bool caret_on) {
    draw_button(rt, brush, fonts, D2D1::RectF(x, y, x + 136.0f, y + 30.0f),
                L"← Back to Profiles", false, false, HitKind::EditorBack, 0, {}, config);
    y += 42.0f;

    draw_section_header(rt, brush, fonts, x, y, w,
                        ed_id_.empty() ? L"New SSH Profile" : L"Edit SSH Profile", config);

    if (const float t_alpha = current_toast_alpha(); t_alpha > 0.01f) {
        const D2D1_RECT_F tr = D2D1::RectF(x, y, x + w, y + 30.0f);
        brush->SetColor(D2D1::ColorF(0.95f, 0.35f, 0.35f, 0.16f * t_alpha));
        rt->FillRoundedRectangle(D2D1::RoundedRect(tr, 6.0f, 6.0f), brush);
        brush->SetColor(D2D1::ColorF(1.0f, 0.55f, 0.50f, t_alpha));
        const std::wstring wt = utf8_to_wide(toast_msg_);
        rt->DrawTextW(wt.c_str(), static_cast<UINT32>(wt.size()), fonts.body,
                      D2D1::RectF(tr.left + 12.0f, tr.top, tr.right - 12.0f, tr.bottom), brush);
        y += 40.0f;
    }

    auto labeled_input = [&](std::wstring_view label, InputId id, std::string_view val,
                             std::wstring_view ph, bool masked) {
        brush->SetColor(to_d2d(config.colors.foreground));
        rt->DrawTextW(label.data(), static_cast<UINT32>(label.size()), fonts.body_bold,
                      D2D1::RectF(x, y, x + 160.0f, y + 34.0f), brush);
        draw_input_box(rt, brush, fonts, D2D1::RectF(x + 165.0f, y, x + w, y + 34.0f),
                       id, val, ph, masked, caret_on, config);
        y += 44.0f;
    };

    labeled_input(L"Profile Name", InputId::ProfName, ed_name_, L"e.g. Prod Server", false);

    // Host + Port side by side
    brush->SetColor(to_d2d(config.colors.foreground));
    rt->DrawTextW(L"Host & Port", 11, fonts.body_bold, D2D1::RectF(x, y, x + 160.0f, y + 34.0f), brush);
    const float port_w = 90.0f;
    draw_input_box(rt, brush, fonts, D2D1::RectF(x + 165.0f, y, x + w - port_w - 10.0f, y + 34.0f),
                   InputId::ProfHost, ed_host_, L"hostname or IP", false, caret_on, config);
    draw_input_box(rt, brush, fonts, D2D1::RectF(x + w - port_w, y, x + w, y + 34.0f),
                   InputId::ProfPort, ed_port_, L"22", false, caret_on, config);
    y += 44.0f;

    labeled_input(L"Username", InputId::ProfUser, ed_user_, L"root / ubuntu", false);

    // Auth method dropdown selector
    brush->SetColor(to_d2d(config.colors.foreground));
    rt->DrawTextW(L"Auth Method", 11, fonts.body_bold, D2D1::RectF(x, y, x + 160.0f, y + 34.0f), brush);
    {
        const D2D1_RECT_F pill = D2D1::RectF(x + 165.0f, y, x + w, y + 34.0f);
        const bool is_open = (dropdown_.open && dropdown_.dropdown_id == kEnumAuthMethod);
        const bool hov = pt_in_rect(hover_x_, hover_y_, pill);
        brush->SetColor(D2D1::ColorF(0.04f, 0.05f, 0.07f, 0.96f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(pill, 6.0f, 6.0f), brush);
        brush->SetColor(is_open ? to_d2d(config.colors.accent)
                                : (hov ? to_d2d(config.colors.accent, 0.8f) : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f)));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(pill, 6.0f, 6.0f), brush, is_open ? 1.5f : 1.0f);
        brush->SetColor(to_d2d(config.colors.foreground));
        const std::wstring_view am = auth_method_display(ed_auth_);
        rt->DrawTextW(am.data(), static_cast<UINT32>(am.size()), fonts.body,
                      D2D1::RectF(pill.left + 12.0f, pill.top, pill.right - 26.0f, pill.bottom), brush);
        brush->SetColor(to_d2d(is_open ? config.colors.accent : config.colors.tab_inactive_fg));
        rt->DrawTextW(is_open ? L"▴" : L"▾", 1, fonts.body, D2D1::RectF(pill.right - 22.0f, pill.top, pill.right - 6.0f, pill.bottom), brush);
        hits_.push_back({pill, HitKind::EditorCycleAuth, kEnumAuthMethod, {}});
    }
    y += 44.0f;

    // Key file + Browse button
    brush->SetColor(to_d2d(config.colors.foreground));
    rt->DrawTextW(L"Private Key File", 16, fonts.body_bold, D2D1::RectF(x, y, x + 160.0f, y + 34.0f), brush);
    draw_input_box(rt, brush, fonts, D2D1::RectF(x + 165.0f, y, x + w - 92.0f, y + 34.0f),
                   InputId::ProfKeyPath, ed_key_path_, L"C:\\Users\\...\\.ssh\\id_ed25519 or id_rsa", false, caret_on, config);
    draw_button(rt, brush, fonts, D2D1::RectF(x + w - 82.0f, y, x + w, y + 34.0f),
                L"Browse...", false, false, HitKind::EditorBrowseKey, 0, {}, config);
    y += 44.0f;

    labeled_input(L"Group (optional)", InputId::ProfGroup, ed_group_, L"Production / Homelab", false);

    // Jump Host (ProxyJump / Bastion) dropdown selector
    brush->SetColor(to_d2d(config.colors.foreground));
    rt->DrawTextW(L"Jump Host", 9, fonts.body_bold, D2D1::RectF(x, y, x + 160.0f, y + 34.0f), brush);
    {
        const D2D1_RECT_F pill = D2D1::RectF(x + 165.0f, y, x + w, y + 34.0f);
        const bool is_open = (dropdown_.open && dropdown_.dropdown_id == kEnumJumpHost);
        const bool hov = pt_in_rect(hover_x_, hover_y_, pill);
        brush->SetColor(D2D1::ColorF(0.04f, 0.05f, 0.07f, 0.96f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(pill, 6.0f, 6.0f), brush);
        brush->SetColor(is_open ? to_d2d(config.colors.accent)
                                : (hov ? to_d2d(config.colors.accent, 0.8f) : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f)));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(pill, 6.0f, 6.0f), brush, is_open ? 1.5f : 1.0f);

        std::wstring jdisp = L"None (Direct connection)";
        if (!ed_jump_host_.empty()) {
            if (const auto* jp = profiles.find_by_id(ed_jump_host_)) {
                jdisp = utf8_to_wide(jp->name + " (" + jp->host + ")");
            } else {
                jdisp = utf8_to_wide(ed_jump_host_);
            }
        }
        brush->SetColor(ed_jump_host_.empty() ? to_d2d(config.colors.tab_inactive_fg) : to_d2d(config.colors.foreground));
        rt->DrawTextW(jdisp.c_str(), static_cast<UINT32>(jdisp.size()), fonts.body,
                      D2D1::RectF(pill.left + 12.0f, pill.top, pill.right - 26.0f, pill.bottom),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        brush->SetColor(to_d2d(is_open ? config.colors.accent : config.colors.tab_inactive_fg));
        rt->DrawTextW(is_open ? L"▴" : L"▾", 1, fonts.body, D2D1::RectF(pill.right - 22.0f, pill.top, pill.right - 6.0f, pill.bottom), brush);
        hits_.push_back({pill, HitKind::EditorCycleJumpHost, kEnumJumpHost, {}});
    }
    y += 44.0f;

    labeled_input(L"Password / Pass", InputId::ProfSecret, ed_secret_.view(),
                  ed_has_saved_secret_ ? L"Saved in CredManager (leave blank to keep)"
                                       : L"Optional (stored in Windows Credential Manager)",
                  true);

    // Strict host key toggle
    brush->SetColor(to_d2d(config.colors.foreground));
    rt->DrawTextW(L"Strict Host Key", 15, fonts.body_bold, D2D1::RectF(x, y + 4.0f, x + 160.0f, y + 28.0f), brush);
    brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
    rt->DrawTextW(L"Verify known_hosts fingerprint & block MITM changes", 51, fonts.sub,
                  D2D1::RectF(x + 165.0f, y + 6.0f, x + w - 56.0f, y + 28.0f), brush);
    {
        const D2D1_RECT_F sw = D2D1::RectF(x + w - 44.0f, y + 4.0f, x + w, y + 28.0f);
        if (ed_strict_) {
            brush->SetColor(to_d2d(config.colors.accent));
            rt->FillRoundedRectangle(D2D1::RoundedRect(sw, 12.0f, 12.0f), brush);
        } else {
            brush->SetColor(D2D1::ColorF(0.05f, 0.06f, 0.08f, 0.95f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(sw, 12.0f, 12.0f), brush);
            brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.22f));
            rt->DrawRoundedRectangle(D2D1::RoundedRect(sw, 12.0f, 12.0f), brush, 1.2f);
        }
        const float tx = ed_strict_ ? (sw.right - 12.0f) : (sw.left + 12.0f);
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.96f));
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(tx, (sw.top + sw.bottom) * 0.5f), 8.5f, 8.5f), brush);
        hits_.push_back({sw, HitKind::EditorToggleStrict, 0, {}});
    }
    y += 42.0f;

    // Forward SSH Agent toggle (opt-in per host, read-only list/sign allowlist)
    brush->SetColor(to_d2d(config.colors.foreground));
    rt->DrawTextW(L"Forward Agent", 13, fonts.body_bold, D2D1::RectF(x, y + 4.0f, x + 160.0f, y + 28.0f), brush);
    brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
    rt->DrawTextW(L"Forward OpenSSH Agent / Pageant (read-only) — trusted hosts only", 64, fonts.sub,
                  D2D1::RectF(x + 165.0f, y + 6.0f, x + w - 56.0f, y + 28.0f), brush);
    {
        const D2D1_RECT_F sw = D2D1::RectF(x + w - 44.0f, y + 4.0f, x + w, y + 28.0f);
        if (ed_forward_agent_) {
            brush->SetColor(to_d2d(config.colors.accent));
            rt->FillRoundedRectangle(D2D1::RoundedRect(sw, 12.0f, 12.0f), brush);
        } else {
            brush->SetColor(D2D1::ColorF(0.05f, 0.06f, 0.08f, 0.95f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(sw, 12.0f, 12.0f), brush);
            brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.22f));
            rt->DrawRoundedRectangle(D2D1::RoundedRect(sw, 12.0f, 12.0f), brush, 1.2f);
        }
        const float tx = ed_forward_agent_ ? (sw.right - 12.0f) : (sw.left + 12.0f);
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.96f));
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(tx, (sw.top + sw.bottom) * 0.5f), 8.5f, 8.5f), brush);
        hits_.push_back({sw, HitKind::EditorToggleForwardAgent, 0, {}});
    }
    y += 46.0f;

    // Bottom Save / Save & Connect buttons
    draw_button(rt, brush, fonts, D2D1::RectF(x + 165.0f, y, x + 285.0f, y + 36.0f),
                L"Save Profile", false, false, HitKind::EditorSave, 0, {}, config);
    draw_button(rt, brush, fonts, D2D1::RectF(x + 295.0f, y, x + 445.0f, y + 36.0f),
                L"Save & Connect", true, false, HitKind::EditorSaveAndConnect, 0, {}, config);
    y += 50.0f;
}

void SettingsView::draw_appearance_page(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    const SettingsFonts& fonts,
    float x,
    float& y,
    float w,
    const AppConfig& config,
    bool caret_on) {
    draw_section_header(rt, brush, fonts, x, y, w, L"Appearance", config);

    // Font family text input row
    {
        const float row_h = 56.0f;
        brush->SetColor(to_d2d(config.colors.foreground));
        rt->DrawTextW(L"Font family", 11, fonts.body_bold, D2D1::RectF(x, y + 4.0f, x + w - 230.0f, y + 26.0f), brush);
        brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
        rt->DrawTextW(L"Monospace font rendered via DirectWrite (press Enter to apply)", 62, fonts.sub,
                      D2D1::RectF(x, y + 26.0f, x + w - 230.0f, y + 48.0f), brush);
        draw_input_box(rt, brush, fonts, D2D1::RectF(x + w - 210.0f, y + 10.0f, x + w, y + 42.0f),
                       InputId::FontFamily, config.font_family, L"Cascadia Mono", false, caret_on, config);
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.05f));
        rt->FillRectangle(D2D1::RectF(x, y + row_h - 1.0f, x + w, y + row_h), brush);
        y += row_h + 6.0f;
    }

    wchar_t buf[32];
    std::swprintf(buf, 32, L"%.1f pt", config.font_size);
    draw_stepper_row(rt, brush, fonts, x, y, w, L"Font size", L"Terminal text size in points (click value to type, or Ctrl+= / -)",
                     buf, InputId::NumFontSize, kStepFontSizeDec, kStepFontSizeInc, caret_on, config);

    std::swprintf(buf, 32, L"%.2f×", config.line_height);
    draw_stepper_row(rt, brush, fonts, x, y, w, L"Line height", L"Vertical spacing multiplier between terminal rows",
                     buf, InputId::NumLineHeight, kStepLineHeightDec, kStepLineHeightInc, caret_on, config);

    std::swprintf(buf, 32, L"%d px", config.padding);
    draw_stepper_row(rt, brush, fonts, x, y, w, L"Window padding", L"Inner margin around the terminal grid",
                     buf, InputId::NumPadding, kStepPaddingDec, kStepPaddingInc, caret_on, config);

    draw_toggle_row(rt, brush, fonts, x, y, w, L"Transparent background (OS backdrop)",
                    L"Let windows and desktop behind ZeroTerm show through (text stays 100% sharp)",
                    config.transparent_background, kToggleTransparentBg, config);

    draw_pill_row(rt, brush, fonts, x, y, w, L"Backdrop style",
                  L"Sharp transparent glass or hardware GPU Gaussian blur behind the window",
                  backdrop_display(config.backdrop), kEnumBackdrop, config);

    std::swprintf(buf, 32, L"%.0f px", config.backdrop_blur);
    draw_stepper_row(rt, brush, fonts, x, y, w, L"Backdrop blur",
                     L"GPU Gaussian blur strength when using Clear (Blur) (0–60 px)",
                     buf, InputId::NumBackdropBlur, kStepBackdropBlurDec, kStepBackdropBlurInc, caret_on, config);

    std::swprintf(buf, 32, L"%.0f%%", config.opacity * 100.0f);
    draw_stepper_row(rt, brush, fonts, x, y, w, L"Background opacity",
                     L"Theme tint over OS background when transparent (0% = pure glass, 100% = solid)",
                     buf, InputId::NumWinOpacity, kStepWinOpacityDec, kStepWinOpacityInc, caret_on, config);

    draw_pill_row(rt, brush, fonts, x, y, w, L"Cursor shape", L"Default visual cursor indicator",
                  cursor_display(config.cursor_style), kEnumCursorStyle, config);

    y += 14.0f;
    draw_section_header(rt, brush, fonts, x, y, w, L"Background image", config);

    // Local image file picker row (100% local PC files — zero online fetching)
    {
        const float row_h = 56.0f;
        const float btn_clear_w = config.background_image.empty() ? 0.0f : 64.0f;
        const float btn_browse_w = 88.0f;
        const float gap_w = config.background_image.empty() ? 8.0f : 16.0f;
        const float ctrl_total_w = 340.0f;
        const float input_w = ctrl_total_w - btn_browse_w - btn_clear_w - gap_w;

        brush->SetColor(to_d2d(config.colors.foreground));
        rt->DrawTextW(L"Local image", 11, fonts.body_bold, D2D1::RectF(x, y + 4.0f, x + w - ctrl_total_w - 16.0f, y + 26.0f), brush);
        brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
        rt->DrawTextW(L"PNG, JPG, BMP, or WebP from your PC", 35, fonts.sub,
                      D2D1::RectF(x, y + 26.0f, x + w - ctrl_total_w - 16.0f, y + 48.0f), brush);

        const float rx = x + w - ctrl_total_w;
        draw_input_box(rt, brush, fonts, D2D1::RectF(rx, y + 10.0f, rx + input_w, y + 42.0f),
                       InputId::BgImagePath, config.background_image, L"No background image", false, caret_on, config);
        const float bx = rx + input_w + 8.0f;
        draw_button(rt, brush, fonts, D2D1::RectF(bx, y + 10.0f, bx + btn_browse_w, y + 42.0f),
                    L"Browse...", false, false, HitKind::BrowseBgImage, 0, {}, config);
        if (!config.background_image.empty()) {
            const float cx = bx + btn_browse_w + 8.0f;
            draw_button(rt, brush, fonts, D2D1::RectF(cx, y + 10.0f, cx + btn_clear_w, y + 42.0f),
                        L"Clear", false, true, HitKind::ClearBgImage, 0, {}, config);
        }

        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.05f));
        rt->FillRectangle(D2D1::RectF(x, y + row_h - 1.0f, x + w, y + row_h), brush);
        y += row_h + 6.0f;
    }

    draw_pill_row(rt, brush, fonts, x, y, w, L"Image fit", L"How the background scales to fill the window",
                  bg_fit_display(config.background_fit), kEnumBgFit, config);

    std::swprintf(buf, 32, L"%.0f%%", config.background_opacity * 100.0f);
    draw_stepper_row(rt, brush, fonts, x, y, w, L"Opacity (Alpha)", L"Transparency of the wallpaper over theme background (0–100%)",
                     buf, InputId::NumBgOpacity, kStepBgOpacityDec, kStepBgOpacityInc, caret_on, config);

    std::swprintf(buf, 32, L"%.0f%%", config.background_brightness * 100.0f);
    draw_stepper_row(rt, brush, fonts, x, y, w, L"Brightness", L"Dim or brighten the background image (10–200%)",
                     buf, InputId::NumBgBrightness, kStepBgBrightnessDec, kStepBgBrightnessInc, caret_on, config);

    std::swprintf(buf, 32, L"%.0f px", config.background_blur);
    draw_stepper_row(rt, brush, fonts, x, y, w, L"Blur radius", L"Gaussian blur radius for better text contrast (0–40 px)",
                     buf, InputId::NumBgBlur, kStepBgBlurDec, kStepBgBlurInc, caret_on, config);

    y += 14.0f;
    draw_section_header(rt, brush, fonts, x, y, w, L"Color scheme", config);

    // 3-column theme preset cards with live palette swatches
    const auto& presets = theme_presets();
    const int cols = 3;
    const float gap = 12.0f;
    const float card_w = (w - gap * (cols - 1)) / static_cast<float>(cols);
    const float card_h = 74.0f;

    for (size_t i = 0; i < presets.size(); ++i) {
        const int col = static_cast<int>(i % cols);
        const int row = static_cast<int>(i / cols);
        const float cx = x + static_cast<float>(col) * (card_w + gap);
        const float cy = y + static_cast<float>(row) * (card_h + gap);
        const D2D1_RECT_F rc = D2D1::RectF(cx, cy, cx + card_w, cy + card_h);

        const bool active = (config.colors.background == presets[i].palette.background &&
                             config.colors.accent == presets[i].palette.accent);
        const bool hov = pt_in_rect(hover_x_, hover_y_, rc);

        brush->SetColor(to_d2d(presets[i].palette.background));
        rt->FillRoundedRectangle(D2D1::RoundedRect(rc, 8.0f, 8.0f), brush);
        brush->SetColor(active ? to_d2d(presets[i].palette.accent)
                               : (hov ? D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.35f)
                                      : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.12f)));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(rc, 8.0f, 8.0f), brush, active ? 2.0f : 1.0f);

        brush->SetColor(to_d2d(presets[i].palette.foreground));
        rt->DrawTextW(presets[i].name, static_cast<UINT32>(std::wcslen(presets[i].name)), fonts.body_bold,
                      D2D1::RectF(rc.left + 12.0f, rc.top + 10.0f, rc.right - 10.0f, rc.top + 32.0f), brush);

        // 6 mini palette color dots
        static constexpr size_t kSwatchIdx[6] = {1, 2, 3, 4, 5, 6};
        for (size_t s = 0; s < 6; ++s) {
            brush->SetColor(to_d2d(presets[i].palette.ansi[kSwatchIdx[s]]));
            rt->FillEllipse(D2D1::Ellipse(
                D2D1::Point2F(rc.left + 18.0f + static_cast<float>(s) * 18.0f, rc.bottom - 20.0f),
                5.5f, 5.5f), brush);
        }

        hits_.push_back({rc, HitKind::ApplyTheme, static_cast<int>(i), {}});
    }

    const int num_rows = static_cast<int>((presets.size() + cols - 1) / cols);
    y += static_cast<float>(num_rows) * (card_h + gap) + 8.0f;
}

void SettingsView::draw_terminal_page(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    const SettingsFonts& fonts,
    float x,
    float& y,
    float w,
    const AppConfig& config,
    bool caret_on) {
    draw_section_header(rt, brush, fonts, x, y, w, L"Terminal", config);

    draw_stepper_row(rt, brush, fonts, x, y, w, L"Scrollback buffer",
                     L"Number of history lines retained per tab",
                     std::to_wstring(config.scrollback_lines),
                     InputId::NumScrollback, kStepScrollbackDec, kStepScrollbackInc, caret_on, config);

    draw_pill_row(rt, brush, fonts, x, y, w, L"TERM environment",
                  L"Terminal capabilities advertised to remote SSH PTY",
                  utf8_to_wide(config.term), kEnumTermType, config);

    draw_toggle_row(rt, brush, fonts, x, y, w, L"Cursor blink",
                    L"Blink the active terminal cursor when window is focused",
                    config.cursor_blink, kToggleCursorBlink, config);

    draw_toggle_row(rt, brush, fonts, x, y, w, L"Mute all terminal sounds",
                    L"Silence terminal bell (BEL) alerts across all tabs and panes",
                    config.mute_bell, kToggleMuteBell, config);

    y += 12.0f;
    draw_section_header(rt, brush, fonts, x, y, w, L"Clipboard & Selection", config);

    draw_toggle_row(rt, brush, fonts, x, y, w, L"Copy on select",
                    L"Automatically copy highlighted terminal text to clipboard",
                    config.copy_on_select, kToggleCopyOnSelect, config);

    draw_toggle_row(rt, brush, fonts, x, y, w, L"Scroll to bottom on paste",
                    L"Automatically scroll to the live prompt when pasting while scrolled up",
                    config.scroll_on_paste, kToggleScrollOnPaste, config);

    draw_toggle_row(rt, brush, fonts, x, y, w, L"Allow remote clipboard write (OSC 52)",
                    L"Allow remote SSH apps (e.g. tmux/vim) to write to clipboard (reads always blocked)",
                    config.allow_osc52_clipboard, kToggleAllowOsc52, config);
}

void SettingsView::draw_ssh_page(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    const SettingsFonts& fonts,
    float x,
    float& y,
    float w,
    const AppConfig& config,
    bool caret_on) {
    draw_section_header(rt, brush, fonts, x, y, w, L"SSH & Security", config);

    draw_toggle_row(rt, brush, fonts, x, y, w, L"Strict host key checking",
                    L"Enforce known_hosts SHA-256 verification globally across all profiles",
                    config.strict_host_key_checking, kToggleStrictHostKey, config);

    draw_stepper_row(rt, brush, fonts, x, y, w, L"Keepalive interval",
                     L"Seconds between SSH_MSG_IGNORE heartbeats (0 = disabled)",
                     std::to_wstring(config.keepalive_interval_sec) + L" s",
                     InputId::NumKeepalive, kStepKeepaliveDec, kStepKeepaliveInc, caret_on, config);

    draw_stepper_row(rt, brush, fonts, x, y, w, L"Connect timeout",
                     L"Maximum seconds to wait for TCP + SSH handshake",
                     std::to_wstring(config.connect_timeout_sec) + L" s",
                     InputId::NumTimeout, kStepTimeoutDec, kStepTimeoutInc, caret_on, config);

    y += 14.0f;
    draw_section_header(rt, brush, fonts, x, y, w, L"Cipher Suite & Storage", config);

    // Sleek security summary card
    const D2D1_RECT_F card = D2D1::RectF(x, y, x + w, y + 112.0f);
    brush->SetColor(to_d2d(config.colors.tab_bar_bg, 0.85f));
    rt->FillRoundedRectangle(D2D1::RoundedRect(card, 8.0f, 8.0f), brush);
    brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.08f));
    rt->DrawRoundedRectangle(D2D1::RoundedRect(card, 8.0f, 8.0f), brush, 1.0f);

    const std::wstring info =
        L"Key Exchange:   curve25519-sha256 + Strict KEX (CVE-2023-48795 Terrapin-safe)\n"
        L"Ciphers:        chacha20-poly1305@openssh.com, aes256-gcm@openssh.com, aes256-ctr\n"
        L"Host & Keys:    ssh-ed25519, rsa-sha2-512/256, ecdsa-sha2-nistp256, ssh-agent / Pageant\n"
        L"Secret Vault:   Windows Credential Manager (DPAPI) — zero plaintext passwords on disk";
    brush->SetColor(to_d2d(config.colors.foreground, 0.9f));
    rt->DrawTextW(info.c_str(), static_cast<UINT32>(info.size()), fonts.mono,
                  D2D1::RectF(card.left + 16.0f, card.top + 14.0f, card.right - 16.0f, card.bottom - 10.0f), brush);
    y += 128.0f;

    draw_button(rt, brush, fonts, D2D1::RectF(x, y, x + 168.0f, y + 34.0f),
                L"Open config.toml", false, false, HitKind::OpenConfigFile, 0, {}, config);
    draw_button(rt, brush, fonts, D2D1::RectF(x + 178.0f, y, x + 360.0f, y + 34.0f),
                L"Open ZeroTerm Folder", false, false, HitKind::OpenConfigFolder, 0, {}, config);
    y += 50.0f;
}

void SettingsView::draw_hotkeys_page(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    const SettingsFonts& fonts,
    float x,
    float& y,
    float w,
    const AppConfig& config,
    bool caret_on) {
    draw_section_header(rt, brush, fonts, x, y, w, L"Hotkeys", config);

    // Subtle hint subtitle right beneath heading
    brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
    const wchar_t* hint = L"Click any shortcut box to record a new keybind  ·  Esc cancels  ·  Backspace unbinds";
    rt->DrawTextW(hint, static_cast<UINT32>(std::wcslen(hint)), fonts.sub,
                  D2D1::RectF(x, y - 10.0f, x + w, y + 12.0f), brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    y += 18.0f;

    // Inline conflict resolution banner when chosen shortcut is already occupied
    if (hotkey_conflict_.active) {
        const float ch = 78.0f;
        const D2D1_RECT_F card = D2D1::RectF(x, y, x + w, y + ch);
        brush->SetColor(D2D1::ColorF(0.95f, 0.45f, 0.25f, 0.14f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(card, 7.0f, 7.0f), brush);
        brush->SetColor(D2D1::ColorF(0.98f, 0.62f, 0.30f, 0.65f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(card, 7.0f, 7.0f), brush, 1.2f);

        const std::wstring cmsg =
            utf8_to_wide(hotkey_conflict_.new_chord + " is already assigned to \"" +
                         hotkey_conflict_.conflict_label + "\".");
        brush->SetColor(D2D1::ColorF(1.0f, 0.78f, 0.52f, 1.0f));
        rt->DrawTextW(cmsg.c_str(), static_cast<UINT32>(cmsg.size()), fonts.body_bold,
                      D2D1::RectF(card.left + 14.0f, card.top + 8.0f, card.right - 14.0f, card.top + 32.0f),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        const float by0 = card.top + 38.0f;
        const float by1 = by0 + 28.0f;
        float bx = card.left + 14.0f;
        if (!hotkey_conflict_.old_chord.empty()) {
            draw_button(rt, brush, fonts, D2D1::RectF(bx, by0, bx + 132.0f, by1),
                        L"Swap Keybinds", true, false, HitKind::HotkeyConflictSwap, 0, {}, config);
            bx += 140.0f;
            draw_button(rt, brush, fonts, D2D1::RectF(bx, by0, bx + 190.0f, by1),
                        L"Reassign & Unbind Other", false, false, HitKind::HotkeyConflictUnbindOther, 0, {}, config);
            bx += 198.0f;
        } else {
            draw_button(rt, brush, fonts, D2D1::RectF(bx, by0, bx + 190.0f, by1),
                        L"Reassign & Unbind Other", true, false, HitKind::HotkeyConflictUnbindOther, 0, {}, config);
            bx += 198.0f;
        }
        draw_button(rt, brush, fonts, D2D1::RectF(bx, by0, bx + 80.0f, by1),
                    L"Cancel", false, false, HitKind::HotkeyConflictCancel, 0, {}, config);
        y += ch + 12.0f;
    } else if (!hotkey_status_msg_.empty()) {
        const D2D1_RECT_F tr = D2D1::RectF(x, y, x + w, y + 30.0f);
        if (hotkey_status_is_warn_) {
            brush->SetColor(D2D1::ColorF(0.95f, 0.45f, 0.25f, 0.14f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(tr, 6.0f, 6.0f), brush);
            brush->SetColor(D2D1::ColorF(1.0f, 0.72f, 0.44f, 1.0f));
        } else {
            brush->SetColor(to_d2d(config.colors.accent, 0.14f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(tr, 6.0f, 6.0f), brush);
            brush->SetColor(to_d2d(config.colors.accent));
        }
        const std::wstring wt = utf8_to_wide(hotkey_status_msg_);
        rt->DrawTextW(wt.c_str(), static_cast<UINT32>(wt.size()), fonts.sub,
                      D2D1::RectF(tr.left + 12.0f, tr.top, tr.right - 12.0f, tr.bottom),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        y += 38.0f;
    }

    for (const auto& row : kHotkeyRows) {
        std::string chord;
        if (auto it = config.keybinds.find(row.key); it != config.keybinds.end()) {
            chord = it->second;
        }

        const float row_h = 40.0f;
        const bool is_recording = (recording_hotkey_key_ == row.key);
        const bool is_conflict_row = (hotkey_conflict_.active && hotkey_conflict_.conflict_key == row.key);

        brush->SetColor(is_conflict_row
            ? D2D1::ColorF(1.0f, 0.75f, 0.48f, 1.0f)
            : to_d2d(config.colors.foreground));
        rt->DrawTextW(row.desc_w, static_cast<UINT32>(std::wcslen(row.desc_w)), fonts.body,
                      D2D1::RectF(x, y, x + w - 182.0f, y + row_h), brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        const D2D1_RECT_F badge = D2D1::RectF(x + w - 172.0f, y + 5.0f, x + w, y + row_h - 5.0f);
        const bool hov = pt_in_rect(hover_x_, hover_y_, badge);

        if (is_recording) {
            brush->SetColor(to_d2d(config.colors.accent, 0.16f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(badge, 5.0f, 5.0f), brush);
            brush->SetColor(to_d2d(config.colors.accent));
            rt->DrawRoundedRectangle(D2D1::RoundedRect(badge, 5.0f, 5.0f), brush, 1.6f);
            brush->SetColor(to_d2d(config.colors.foreground));
            const wchar_t* rec = caret_on ? L"Press keys...|" : L"Press keys...";
            draw_centered_text(rt, rec, fonts.mono, D2D1::RectF(badge.left + 4.0f, badge.top, badge.right - 4.0f, badge.bottom), brush);
        } else {
            brush->SetColor(hov ? D2D1::ColorF(0.08f, 0.10f, 0.14f, 0.98f)
                                : D2D1::ColorF(0.04f, 0.05f, 0.07f, 0.95f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(badge, 5.0f, 5.0f), brush);
            if (is_conflict_row) {
                brush->SetColor(D2D1::ColorF(0.98f, 0.62f, 0.30f, 0.85f));
            } else if (hov) {
                brush->SetColor(to_d2d(config.colors.accent, 0.78f));
            } else {
                brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f));
            }
            rt->DrawRoundedRectangle(D2D1::RoundedRect(badge, 5.0f, 5.0f), brush, (hov || is_conflict_row) ? 1.3f : 1.0f);

            const std::wstring wc = chord.empty() ? L"Unbound" : utf8_to_wide(chord);
            brush->SetColor(chord.empty()
                ? to_d2d(config.colors.tab_inactive_fg, 0.7f)
                : (is_conflict_row ? D2D1::ColorF(1.0f, 0.75f, 0.48f, 1.0f) : to_d2d(config.colors.accent)));
            draw_centered_text(rt, wc, fonts.mono, D2D1::RectF(badge.left + 4.0f, badge.top, badge.right - 4.0f, badge.bottom), brush);
        }

        hits_.push_back({badge, HitKind::HotkeyRecord, 0, row.key});

        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.05f));
        rt->FillRectangle(D2D1::RectF(x, y + row_h - 1.0f, x + w, y + row_h), brush);
        y += row_h + 2.0f;
    }

    y += 14.0f;
    draw_button(rt, brush, fonts, D2D1::RectF(x, y, x + 204.0f, y + 34.0f),
                L"Customize in config.toml", false, false, HitKind::OpenConfigFile, 0, {}, config);
    draw_button(rt, brush, fonts, D2D1::RectF(x + 214.0f, y, x + 394.0f, y + 34.0f),
                L"Reset All to Defaults", false, false, HitKind::HotkeyResetDefaults, 0, {}, config);
    y += 48.0f;
}

void SettingsView::draw_about_page(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    const SettingsFonts& fonts,
    float x,
    float& y,
    float w,
    const AppConfig& config) {
    draw_section_header(rt, brush, fonts, x, y, w, L"About", config);

    // ---- 1. Hero Card ----
    {
        const float card_alpha = config.transparent_background
            ? std::clamp(config.opacity * 0.60f + 0.25f, 0.30f, 0.88f)
            : 0.88f;
        const bool compact_btns = (w < 560.0f);
        const float hero_h = compact_btns ? 174.0f : 138.0f;
        const D2D1_RECT_F card = D2D1::RectF(x, y, x + w, y + hero_h);
        brush->SetColor(to_d2d(config.colors.tab_bar_bg, card_alpha));
        rt->FillRoundedRectangle(D2D1::RoundedRect(card, 10.0f, 10.0f), brush);
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.09f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(card, 10.0f, 10.0f), brush, 1.0f);

        // Vector ">_" ZeroTerm emblem badge
        const D2D1_RECT_F logo_rc = D2D1::RectF(x + 20.0f, y + 20.0f, x + 76.0f, y + 76.0f);
        brush->SetColor(to_d2d(config.colors.accent, 0.16f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(logo_rc, 12.0f, 12.0f), brush);
        brush->SetColor(to_d2d(config.colors.accent, 0.55f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(logo_rc, 12.0f, 12.0f), brush, 1.4f);

        const float lcx = (logo_rc.left + logo_rc.right) * 0.5f;
        const float lcy = (logo_rc.top + logo_rc.bottom) * 0.5f;
        brush->SetColor(to_d2d(config.colors.accent));
        rt->DrawLine(D2D1::Point2F(lcx - 13.0f, lcy - 8.5f), D2D1::Point2F(lcx - 3.0f, lcy), brush, 2.4f);
        rt->DrawLine(D2D1::Point2F(lcx - 13.0f, lcy + 8.5f), D2D1::Point2F(lcx - 3.0f, lcy), brush, 2.4f);
        rt->DrawLine(D2D1::Point2F(lcx + 2.0f, lcy + 8.5f), D2D1::Point2F(lcx + 14.0f, lcy + 8.5f), brush, 2.4f);

        // Title + Version Pill
        const float tx = x + 94.0f;
        brush->SetColor(to_d2d(config.colors.foreground));
        rt->DrawTextW(L"ZeroTerm", 8, fonts.heading, D2D1::RectF(tx, y + 18.0f, tx + 115.0f, y + 48.0f), brush);

        const D2D1_RECT_F badge_rc = D2D1::RectF(tx + 106.0f, y + 23.0f, tx + 162.0f, y + 45.0f);
        brush->SetColor(to_d2d(config.colors.accent, 0.18f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(badge_rc, 11.0f, 11.0f), brush);
        brush->SetColor(to_d2d(config.colors.accent, 0.55f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(badge_rc, 11.0f, 11.0f), brush, 1.0f);
        const std::wstring vpill = std::wstring(L"v") + kAppVersionW;
        brush->SetColor(to_d2d(config.colors.accent));
        draw_centered_text(rt, vpill, fonts.body_bold, badge_rc, brush);

        brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
        const std::wstring tagline = L"Native Windows SSH-2, SFTP & Terminal Client";
        rt->DrawTextW(tagline.c_str(), static_cast<UINT32>(tagline.size()), fonts.body,
                      D2D1::RectF(tx, y + 50.0f, x + w - 20.0f, y + 72.0f), brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        // Quick action buttons
        const float bx0 = x + 20.0f;
        const float by0 = y + 90.0f;
        const float btn_h = 32.0f;
        if (!compact_btns) {
            draw_button(rt, brush, fonts, D2D1::RectF(bx0, by0, bx0 + 112.0f, by0 + btn_h),
                        L"GitHub", true, false, HitKind::AboutOpenGitHub, 0, {}, config);
            draw_button(rt, brush, fonts, D2D1::RectF(bx0 + 122.0f, by0, bx0 + 270.0f, by0 + btn_h),
                        L"Copy System Info", false, false, HitKind::AboutCopySystemInfo, 0, {}, config);
            draw_button(rt, brush, fonts, D2D1::RectF(bx0 + 280.0f, by0, bx0 + 418.0f, by0 + btn_h),
                        L"Open config.toml", false, false, HitKind::OpenConfigFile, 0, {}, config);
            draw_button(rt, brush, fonts, D2D1::RectF(bx0 + 428.0f, by0, bx0 + 540.0f, by0 + btn_h),
                        L"Data Folder", false, false, HitKind::OpenConfigFolder, 0, {}, config);
        } else {
            const float half = (w - 50.0f) * 0.5f;
            draw_button(rt, brush, fonts, D2D1::RectF(bx0, by0, bx0 + half, by0 + btn_h),
                        L"GitHub", true, false, HitKind::AboutOpenGitHub, 0, {}, config);
            draw_button(rt, brush, fonts, D2D1::RectF(bx0 + half + 10.0f, by0, bx0 + half * 2.0f + 10.0f, by0 + btn_h),
                        L"Copy System Info", false, false, HitKind::AboutCopySystemInfo, 0, {}, config);
            const float by1 = by0 + btn_h + 8.0f;
            draw_button(rt, brush, fonts, D2D1::RectF(bx0, by1, bx0 + half, by1 + btn_h),
                        L"Open config.toml", false, false, HitKind::OpenConfigFile, 0, {}, config);
            draw_button(rt, brush, fonts, D2D1::RectF(bx0 + half + 10.0f, by1, bx0 + half * 2.0f + 10.0f, by1 + btn_h),
                        L"Data Folder", false, false, HitKind::OpenConfigFolder, 0, {}, config);
        }

        y += hero_h + 16.0f;
    }

    if (const float t_alpha = current_toast_alpha(); t_alpha > 0.01f) {
        const std::wstring wt = utf8_to_wide(toast_msg_);
        brush->SetColor(to_d2d(config.colors.accent, t_alpha));
        rt->DrawTextW(wt.c_str(), static_cast<UINT32>(wt.size()), fonts.sub,
                      D2D1::RectF(x, y, x + w, y + 22.0f), brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        y += 28.0f;
    }

    // ---- 2. Build & Runtime Details Card ----
    {
        brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
        rt->DrawTextW(L"BUILD & RUNTIME", 15, fonts.sub, D2D1::RectF(x, y, x + w, y + 20.0f), brush);
        y += 26.0f;

        struct InfoRow {
            const wchar_t* label;
            std::wstring value;
            bool mono;
        };
        const std::wstring ver_val = std::wstring(kAppVersionFullW) + L"  (" + utf8_to_wide(kSshClientBanner) + L")";
        const std::array<InfoRow, 6> rows = {{
            {L"Version",       ver_val, true},
            {L"Platform",      utf8_to_wide(runtime_os_description()), false},
            {L"Build",         utf8_to_wide(runtime_build_description()), false},
            {L"Rendering",     L"Direct2D 1.1 · DirectWrite · Windows.UI.Composition", false},
            {L"Cryptography",  L"Windows CNG · Curve25519 · Ed25519 · ChaCha20-Poly1305", false},
            {L"Configuration", ConfigManager::config_path().wstring(), true},
        }};

        constexpr float kRowH = 38.0f;
        const float card_h = kRowH * static_cast<float>(rows.size()) + 8.0f;
        const float card_alpha = config.transparent_background
            ? std::clamp(config.opacity * 0.55f + 0.22f, 0.26f, 0.84f)
            : 0.78f;
        const D2D1_RECT_F card = D2D1::RectF(x, y, x + w, y + card_h);
        brush->SetColor(to_d2d(config.colors.tab_bar_bg, card_alpha));
        rt->FillRoundedRectangle(D2D1::RoundedRect(card, 8.0f, 8.0f), brush);
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.08f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(card, 8.0f, 8.0f), brush, 1.0f);

        float ry = y + 4.0f;
        const float label_w = 148.0f;
        for (size_t i = 0; i < rows.size(); ++i) {
            brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
            rt->DrawTextW(rows[i].label, static_cast<UINT32>(std::wcslen(rows[i].label)), fonts.body,
                          D2D1::RectF(x + 16.0f, ry, x + 16.0f + label_w, ry + kRowH),
                          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

            brush->SetColor(to_d2d(config.colors.foreground));
            rt->DrawTextW(rows[i].value.c_str(), static_cast<UINT32>(rows[i].value.size()),
                          rows[i].mono ? fonts.mono : fonts.body,
                          D2D1::RectF(x + 16.0f + label_w, ry, x + w - 16.0f, ry + kRowH),
                          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

            if (i + 1 < rows.size()) {
                brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.05f));
                rt->FillRectangle(D2D1::RectF(x + 16.0f, ry + kRowH - 1.0f, x + w - 16.0f, ry + kRowH), brush);
            }
            ry += kRowH;
        }
        y += card_h + 20.0f;
    }

    // ---- 3. Subtle Copyright Footer ----
    brush->SetColor(to_d2d(config.colors.tab_inactive_fg, 0.65f));
    const std::wstring footer = L"Copyright © 2026 ZeroTerm · Native C++20 for Windows";
    rt->DrawTextW(footer.c_str(), static_cast<UINT32>(footer.size()), fonts.sub,
                  D2D1::RectF(x, y, x + w, y + 22.0f), brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    y += 28.0f;
}

void SettingsView::draw_sessions_page(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    const SettingsFonts& fonts,
    float x,
    float& y,
    float w,
    const AppConfig& config,
    const SessionStore* sessions,
    std::string_view live_workspace_summary,
    bool caret_on) {
    draw_section_header(rt, brush, fonts, x, y, w, L"Saved Sessions & Workspaces", config);

    if (startup_chooser_ && sessions && sessions->all().size() > 1) {
        const D2D1_RECT_F banner = D2D1::RectF(x, y, x + w, y + 44.0f);
        brush->SetColor(to_d2d(config.colors.accent, 0.14f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(banner, 7.0f, 7.0f), brush);
        brush->SetColor(to_d2d(config.colors.accent, 0.55f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(banner, 7.0f, 7.0f), brush, 1.0f);
        brush->SetColor(to_d2d(config.colors.foreground));
        const std::wstring msg = L"Choose a saved session below to restore, or pin one with ★ for instant startup.";
        rt->DrawTextW(msg.c_str(), static_cast<UINT32>(msg.size()), fonts.body_bold,
                      D2D1::RectF(banner.left + 14.0f, banner.top, banner.right - 14.0f, banner.bottom),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        y += 56.0f;
    }

    // ---- Save Current Workspace card ----
    {
        const float card_h = 98.0f;
        const D2D1_RECT_F card = D2D1::RectF(x, y, x + w, y + card_h);
        brush->SetColor(to_d2d(config.colors.tab_bar_bg, 0.90f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(card, 8.0f, 8.0f), brush);
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.09f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(card, 8.0f, 8.0f), brush, 1.0f);

        brush->SetColor(to_d2d(config.colors.foreground));
        rt->DrawTextW(L"Save current workspace", 22, fonts.body_bold,
                      D2D1::RectF(x + 16.0f, y + 10.0f, x + w - 16.0f, y + 30.0f), brush);

        const std::wstring wsum = live_workspace_summary.empty()
            ? L"No terminal tabs open yet — open SSH, PowerShell, or CMD tabs to snapshot them."
            : (L"Open now: " + utf8_to_wide(live_workspace_summary));
        brush->SetColor(to_d2d(live_workspace_summary.empty() ? config.colors.tab_inactive_fg : config.colors.accent));
        rt->DrawTextW(wsum.c_str(), static_cast<UINT32>(wsum.size()), fonts.sub,
                      D2D1::RectF(x + 16.0f, y + 29.0f, x + w - 16.0f, y + 48.0f),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        const float btn_w = 152.0f;
        const D2D1_RECT_F inp_rc = D2D1::RectF(x + 16.0f, y + 54.0f, x + w - btn_w - 28.0f, y + 86.0f);
        draw_input_box(rt, brush, fonts, inp_rc, InputId::SessionName, session_name_input_,
                       L"Session name (e.g. Prod Cluster + PowerShell)...", false, caret_on, config);

        const D2D1_RECT_F save_rc = D2D1::RectF(x + w - btn_w - 16.0f, y + 54.0f, x + w - 16.0f, y + 86.0f);
        draw_button(rt, brush, fonts, save_rc, L"Save Session", true, false,
                    HitKind::SessionSaveNew, 0, {}, config);
        y += card_h + 14.0f;
    }

    // ---- Smart startup toggle ----
    draw_toggle_row(
        rt, brush, fonts, x, y, w,
        L"Auto-restore session on startup",
        L"Launches instantly when 1 session exists (or your ★ default); otherwise prompts you to choose",
        config.auto_restore_session, kToggleAutoRestoreSession, config);

    if (const float t_alpha = current_toast_alpha(); t_alpha > 0.01f) {
        const std::wstring wt = utf8_to_wide(toast_msg_);
        brush->SetColor(to_d2d(config.colors.accent, t_alpha));
        rt->DrawTextW(wt.c_str(), static_cast<UINT32>(wt.size()), fonts.sub,
                      D2D1::RectF(x, y, x + w, y + 22.0f), brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        y += 28.0f;
    }

    // ---- Saved Sessions list ----
    brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
    const size_t scount = sessions ? sessions->all().size() : 0;
    const std::wstring subhdr = L"SAVED SESSIONS (" + std::to_wstring(scount) + L")";
    rt->DrawTextW(subhdr.c_str(), static_cast<UINT32>(subhdr.size()), fonts.sub,
                  D2D1::RectF(x, y + 4.0f, x + w, y + 24.0f), brush);
    y += 30.0f;

    if (!sessions || sessions->all().empty()) {
        const D2D1_RECT_F empty_rc = D2D1::RectF(x, y, x + w, y + 76.0f);
        brush->SetColor(to_d2d(config.colors.tab_bar_bg, 0.55f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(empty_rc, 8.0f, 8.0f), brush);
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.06f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(empty_rc, 8.0f, 8.0f), brush, 1.0f);
        brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
        const std::wstring em =
            L"No saved sessions yet. Open your favorite SSH, PowerShell, CMD tabs & split panes,\n"
            L"then click \"Save Session\" above to restore them with one click (or automatically on startup).";
        rt->DrawTextW(em.c_str(), static_cast<UINT32>(em.size()), fonts.sub,
                      D2D1::RectF(x + 18.0f, y + 14.0f, x + w - 18.0f, y + 66.0f), brush);
        y += 90.0f;
        return;
    }

    for (const auto& s : sessions->all()) {
        const float ch = 68.0f;
        const D2D1_RECT_F card = D2D1::RectF(x, y, x + w, y + ch);
        const bool hov = pt_in_rect(hover_x_, hover_y_, card);

        brush->SetColor(to_d2d(config.colors.tab_bar_bg, hov ? 0.96f : 0.78f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(card, 8.0f, 8.0f), brush);
        brush->SetColor(s.is_default
            ? to_d2d(config.colors.accent, 0.65f)
            : (hov ? to_d2d(config.colors.accent, 0.40f) : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.07f)));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(card, 8.0f, 8.0f), brush, s.is_default ? 1.3f : 1.0f);

        // Card body hit region (param = 1 -> double-click launches)
        hits_.push_back({card, HitKind::SessionLaunch, 1, s.id});

        // Action buttons on right side of card
        const float btn_y0 = y + 19.0f;
        const float btn_y1 = y + 49.0f;
        const D2D1_RECT_F del_rc = D2D1::RectF(x + w - 70.0f, btn_y0, x + w - 12.0f, btn_y1);
        const D2D1_RECT_F star_rc = D2D1::RectF(del_rc.left - 40.0f, btn_y0, del_rc.left - 8.0f, btn_y1);
        const D2D1_RECT_F upd_rc = D2D1::RectF(star_rc.left - 76.0f, btn_y0, star_rc.left - 8.0f, btn_y1);
        const D2D1_RECT_F run_rc = D2D1::RectF(upd_rc.left - 86.0f, btn_y0, upd_rc.left - 8.0f, btn_y1);

        // Title + optional "★ Default" badge
        std::wstring title = utf8_to_wide(s.name);
        if (s.is_default) title += L"   ★ Default";
        brush->SetColor(to_d2d(config.colors.foreground));
        rt->DrawTextW(title.c_str(), static_cast<UINT32>(title.size()), fonts.body_bold,
                      D2D1::RectF(x + 16.0f, y + 10.0f, run_rc.left - 12.0f, y + 32.0f),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        // Summary + timestamp subtitle
        std::string sub = s.summary();
        if (!s.saved_at.empty()) sub += "  ·  " + s.saved_at;
        const std::wstring wsub = utf8_to_wide(sub);
        brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
        rt->DrawTextW(wsub.c_str(), static_cast<UINT32>(wsub.size()), fonts.sub,
                      D2D1::RectF(x + 16.0f, y + 34.0f, run_rc.left - 12.0f, y + 56.0f),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        draw_button(rt, brush, fonts, run_rc, L"Launch", true, false,
                    HitKind::SessionLaunch, 0, s.id, config);
        draw_button(rt, brush, fonts, upd_rc, L"Update", false, false,
                    HitKind::SessionOverwrite, 0, s.id, config);
        draw_button(rt, brush, fonts, star_rc, s.is_default ? L"★" : L"☆", s.is_default, false,
                    HitKind::SessionToggleDefault, 0, s.id, config);
        draw_button(rt, brush, fonts, del_rc, L"Del", false, true,
                    HitKind::SessionDelete, 0, s.id, config);

        y += ch + 10.0f;
    }
}

void SettingsView::render(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    const SettingsFonts& fonts,
    D2D1_RECT_F bounds,
    const AppConfig& config,
    const ProfileStore& profiles,
    const SessionStore* sessions,
    std::string_view live_workspace_summary,
    bool caret_on) {
    hits_.clear();

    const D2D1_RECT_F sidebar_rc = D2D1::RectF(bounds.left, bounds.top, bounds.left + kSidebarWidth, bounds.bottom);
    const D2D1_RECT_F content_rc = D2D1::RectF(sidebar_rc.right, bounds.top, bounds.right, bounds.bottom);

    draw_sidebar(rt, brush, fonts, sidebar_rc, config);

    rt->PushAxisAlignedClip(content_rc, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    const float pad_x = 36.0f;
    const float avail_w = std::max(260.0f, (content_rc.right - content_rc.left) - pad_x * 2.0f);
    const float col_w = std::min(kContentMaxWidth, avail_w);
    const float start_x = content_rc.left + pad_x;
    const float start_y = content_rc.top + 24.0f - scroll_y_;
    float y = start_y;

    switch (category_) {
    case SettingsCategory::Profiles:
        draw_profiles_page(rt, brush, fonts, start_x, y, col_w, config, profiles, caret_on);
        break;
    case SettingsCategory::Sessions:
        draw_sessions_page(rt, brush, fonts, start_x, y, col_w, config, sessions, live_workspace_summary, caret_on);
        break;
    case SettingsCategory::Appearance:
        draw_appearance_page(rt, brush, fonts, start_x, y, col_w, config, caret_on);
        break;
    case SettingsCategory::Terminal:
        draw_terminal_page(rt, brush, fonts, start_x, y, col_w, config, caret_on);
        break;
    case SettingsCategory::SshSecurity:
        draw_ssh_page(rt, brush, fonts, start_x, y, col_w, config, caret_on);
        break;
    case SettingsCategory::Hotkeys:
        draw_hotkeys_page(rt, brush, fonts, start_x, y, col_w, config, caret_on);
        break;
    case SettingsCategory::About:
        draw_about_page(rt, brush, fonts, start_x, y, col_w, config);
        break;
    }

    const float total_h = (y - start_y) + 48.0f;
    const float view_h = content_rc.bottom - content_rc.top;
    max_scroll_y_ = std::max(0.0f, total_h - view_h);
    scroll_y_ = std::clamp(scroll_y_, 0.0f, max_scroll_y_);

    // Subtle scrollbar thumb when content overflows
    if (max_scroll_y_ > 1.0f) {
        const float ratio = view_h / total_h;
        const float thumb_h = std::max(30.0f, view_h * ratio);
        const float thumb_y = content_rc.top + (scroll_y_ / max_scroll_y_) * (view_h - thumb_h);
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.18f));
        rt->FillRoundedRectangle(
            D2D1::RoundedRect(D2D1::RectF(content_rc.right - 8.0f, thumb_y + 4.0f, content_rc.right - 3.0f, thumb_y + thumb_h - 4.0f), 2.5f, 2.5f),
            brush);
    }

    rt->PopAxisAlignedClip();

    if (dropdown_.open) {
        draw_dropdown_popup(rt, brush, fonts, bounds, config);
    }
}

void SettingsView::draw_dropdown_popup(
    ID2D1RenderTarget* rt, ID2D1SolidColorBrush* brush, const SettingsFonts& fonts,
    D2D1_RECT_F bounds, const AppConfig& cfg) {
    if (!dropdown_.open || dropdown_.options.empty()) return;

    constexpr float kItemH = 32.0f;
    constexpr float kPad = 5.0f;
    const float menu_h = static_cast<float>(dropdown_.options.size()) * kItemH + kPad * 2.0f;
    const float left = dropdown_.anchor.left;
    const float right = dropdown_.anchor.right;

    // Open below anchor by default; flip upward if near window bottom
    float top = dropdown_.anchor.bottom + 4.0f;
    if (top + menu_h > bounds.bottom - 8.0f && dropdown_.anchor.top - 4.0f - menu_h >= bounds.top + 4.0f) {
        top = dropdown_.anchor.top - 4.0f - menu_h;
    }
    const D2D1_RECT_F menu_rc = D2D1::RectF(left, top, right, top + menu_h);

    // Subtle elevation shadow
    brush->SetColor(D2D1::ColorF(0.0f, 0.0f, 0.0f, 0.45f));
    rt->FillRoundedRectangle(
        D2D1::RoundedRect(D2D1::RectF(menu_rc.left + 2.0f, menu_rc.top + 4.0f, menu_rc.right + 2.0f, menu_rc.bottom + 4.0f), 8.0f, 8.0f),
        brush);

    // Menu background & border
    brush->SetColor(to_d2d(cfg.colors.tab_bar_bg, 0.99f));
    rt->FillRoundedRectangle(D2D1::RoundedRect(menu_rc, 7.0f, 7.0f), brush);
    brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.16f));
    rt->DrawRoundedRectangle(D2D1::RoundedRect(menu_rc, 7.0f, 7.0f), brush, 1.0f);

    float iy = menu_rc.top + kPad;
    for (size_t i = 0; i < dropdown_.options.size(); ++i) {
        const D2D1_RECT_F item_rc = D2D1::RectF(menu_rc.left + kPad, iy, menu_rc.right - kPad, iy + kItemH);
        const bool selected = (static_cast<int>(i) == dropdown_.selected_index);
        const bool hovered = pt_in_rect(hover_x_, hover_y_, item_rc);

        if (hovered) {
            brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.10f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(item_rc, 5.0f, 5.0f), brush);
        } else if (selected) {
            brush->SetColor(to_d2d(cfg.colors.accent, 0.15f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(item_rc, 5.0f, 5.0f), brush);
        }

        brush->SetColor(to_d2d((selected || hovered) ? cfg.colors.foreground : cfg.colors.tab_inactive_fg));
        rt->DrawTextW(
            dropdown_.options[i].c_str(), static_cast<UINT32>(dropdown_.options[i].size()),
            selected ? fonts.body_bold : fonts.body,
            D2D1::RectF(item_rc.left + 10.0f, item_rc.top, item_rc.right - 22.0f, item_rc.bottom),
            brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        if (selected) {
            brush->SetColor(to_d2d(cfg.colors.accent));
            rt->FillEllipse(
                D2D1::Ellipse(D2D1::Point2F(item_rc.right - 12.0f, (item_rc.top + item_rc.bottom) * 0.5f), 3.2f, 3.2f),
                brush);
        }

        hits_.push_back({item_rc, HitKind::DropdownOption, static_cast<int>(i), {}});
        iy += kItemH;
    }
}

void SettingsView::open_dropdown_for(int dropdown_id, D2D1_RECT_F anchor, const AppConfig& config, const ProfileStore* profiles) {
    if (dropdown_.open && dropdown_.dropdown_id == dropdown_id) {
        dropdown_.open = false;
        return;
    }

    dropdown_.open = true;
    dropdown_.dropdown_id = dropdown_id;
    dropdown_.anchor = anchor;
    dropdown_.options.clear();
    dropdown_.str_values.clear();
    dropdown_.selected_index = 0;

    if (dropdown_id == kEnumBackdrop) {
        dropdown_.options = {L"Clear (No Blur)", L"Clear (Blur)"};
        dropdown_.selected_index = (config.backdrop == BackdropStyle::Blur) ? 1 : 0;
    } else if (dropdown_id == kEnumCursorStyle) {
        dropdown_.options = {L"Block", L"Beam (Bar)", L"Underline"};
        dropdown_.selected_index = static_cast<int>(config.cursor_style);
    } else if (dropdown_id == kEnumTermType) {
        dropdown_.options = {L"xterm-256color", L"xterm-kitty", L"xterm", L"vt100"};
        if (config.term == "xterm-kitty") dropdown_.selected_index = 1;
        else if (config.term == "xterm") dropdown_.selected_index = 2;
        else if (config.term == "vt100") dropdown_.selected_index = 3;
        else dropdown_.selected_index = 0;
    } else if (dropdown_id == kEnumAuthMethod) {
        dropdown_.options = {
            L"Auto (Key -> Agent -> Password)",
            L"SSH Agent (OpenSSH / Pageant)",
            L"Private Key File (Ed25519 / RSA / ECDSA)",
            L"Password / Keyboard-Interactive",
        };
        dropdown_.selected_index = static_cast<int>(ed_auth_);
    } else if (dropdown_id == kEnumBgFit) {
        dropdown_.options = {L"Cover (Fill)", L"Contain (Fit)", L"Stretch"};
        dropdown_.selected_index = static_cast<int>(config.background_fit);
    } else if (dropdown_id == kEnumJumpHost) {
        dropdown_.options.push_back(L"None (Direct connection)");
        dropdown_.str_values.push_back("");
        dropdown_.selected_index = 0;
        bool matched = ed_jump_host_.empty();
        if (profiles) {
            for (const auto& p : profiles->profiles()) {
                if (!ed_id_.empty() && p.id == ed_id_) continue; // Cannot jump through self
                dropdown_.options.push_back(utf8_to_wide(p.name + "  (" + p.host + ")"));
                dropdown_.str_values.push_back(p.id);
                if (!matched && (ed_jump_host_ == p.id || ed_jump_host_ == p.name)) {
                    dropdown_.selected_index = static_cast<int>(dropdown_.str_values.size()) - 1;
                    matched = true;
                }
            }
        }
        if (!matched && !ed_jump_host_.empty()) {
            dropdown_.options.push_back(utf8_to_wide(ed_jump_host_ + "  (custom)"));
            dropdown_.str_values.push_back(ed_jump_host_);
            dropdown_.selected_index = static_cast<int>(dropdown_.str_values.size()) - 1;
        }
    } else {
        dropdown_.open = false;
    }
}

void SettingsView::apply_dropdown_selection(
    int dropdown_id,
    int option_idx,
    AppConfig& config,
    const SettingsCallbacks& cb) {
    dropdown_.open = false;
    if (dropdown_id == kEnumBackdrop) {
        config.backdrop = (option_idx == 1) ? BackdropStyle::Blur : BackdropStyle::None;
        // Choosing Clear (Blur) enables transparency and nudges near-opaque values
        // so the GPU blur is immediately visible.
        if (config.backdrop == BackdropStyle::Blur) {
            config.transparent_background = true;
            if (config.opacity > 0.90f) {
                config.opacity = 0.65f;
            }
        }
        if (cb.on_config_changed) cb.on_config_changed();
    } else if (dropdown_id == kEnumCursorStyle) {
        config.cursor_style = static_cast<CursorStyle>(std::clamp(option_idx, 0, 2));
        if (cb.on_config_changed) cb.on_config_changed();
    } else if (dropdown_id == kEnumTermType) {
        static constexpr const char* kTerms[] = {"xterm-256color", "xterm-kitty", "xterm", "vt100"};
        config.term = kTerms[std::clamp(option_idx, 0, 3)];
        if (cb.on_config_changed) cb.on_config_changed();
    } else if (dropdown_id == kEnumAuthMethod) {
        ed_auth_ = static_cast<AuthMethod>(std::clamp(option_idx, 0, 3));
    } else if (dropdown_id == kEnumBgFit) {
        config.background_fit = static_cast<BackgroundFit>(std::clamp(option_idx, 0, 2));
        if (cb.on_config_changed) cb.on_config_changed();
    } else if (dropdown_id == kEnumJumpHost) {
        if (option_idx >= 0 && static_cast<size_t>(option_idx) < dropdown_.str_values.size()) {
            ed_jump_host_ = dropdown_.str_values[static_cast<size_t>(option_idx)];
        }
    }
}

bool SettingsView::on_mouse_move(float x, float y) {
    hover_x_ = x;
    hover_y_ = y;
    return true;
}

bool SettingsView::on_mouse_wheel(int delta) {
    if (dropdown_.open) {
        dropdown_.open = false;
    }
    if (max_scroll_y_ <= 0.0f) return false;
    scroll_y_ = std::clamp(scroll_y_ - static_cast<float>(delta) * 0.45f, 0.0f, max_scroll_y_);
    return true;
}

bool SettingsView::is_numeric_input(InputId id) noexcept {
    switch (id) {
    case InputId::NumFontSize:
    case InputId::NumLineHeight:
    case InputId::NumPadding:
    case InputId::NumBackdropBlur:
    case InputId::NumWinOpacity:
    case InputId::NumScrollback:
    case InputId::NumKeepalive:
    case InputId::NumTimeout:
    case InputId::NumBgOpacity:
    case InputId::NumBgBrightness:
    case InputId::NumBgBlur:
        return true;
    default:
        return false;
    }
}

bool SettingsView::is_float_input(InputId id) noexcept {
    return id == InputId::NumFontSize || id == InputId::NumLineHeight;
}

void SettingsView::begin_numeric_edit(InputId id, const AppConfig& config) {
    char buf[32]{};
    switch (id) {
    case InputId::NumFontSize:     std::snprintf(buf, sizeof(buf), "%.1f", config.font_size); break;
    case InputId::NumLineHeight:   std::snprintf(buf, sizeof(buf), "%.2f", config.line_height); break;
    case InputId::NumPadding:      std::snprintf(buf, sizeof(buf), "%d", config.padding); break;
    case InputId::NumBackdropBlur: std::snprintf(buf, sizeof(buf), "%d", static_cast<int>(std::lround(config.backdrop_blur))); break;
    case InputId::NumWinOpacity:   std::snprintf(buf, sizeof(buf), "%d", static_cast<int>(std::lround(config.opacity * 100.0f))); break;
    case InputId::NumScrollback:   std::snprintf(buf, sizeof(buf), "%d", config.scrollback_lines); break;
    case InputId::NumKeepalive:    std::snprintf(buf, sizeof(buf), "%d", config.keepalive_interval_sec); break;
    case InputId::NumTimeout:      std::snprintf(buf, sizeof(buf), "%d", config.connect_timeout_sec); break;
    case InputId::NumBgOpacity:    std::snprintf(buf, sizeof(buf), "%d", static_cast<int>(std::lround(config.background_opacity * 100.0f))); break;
    case InputId::NumBgBrightness: std::snprintf(buf, sizeof(buf), "%d", static_cast<int>(std::lround(config.background_brightness * 100.0f))); break;
    case InputId::NumBgBlur:       std::snprintf(buf, sizeof(buf), "%d", static_cast<int>(std::lround(config.background_blur))); break;
    default: return;
    }
    num_edit_buf_ = buf;
    num_replace_on_type_ = true;
    focused_input_ = id;
}

void SettingsView::commit_numeric_edit(AppConfig& config, const SettingsCallbacks& cb) {
    if (!is_numeric_input(focused_input_)) return;
    const InputId id = focused_input_;
    focused_input_ = InputId::None;
    num_replace_on_type_ = false;
    if (num_edit_buf_.empty()) return;

    try {
        if (id == InputId::NumFontSize) {
            config.font_size = std::clamp(std::stof(num_edit_buf_), 6.0f, 48.0f);
        } else if (id == InputId::NumLineHeight) {
            config.line_height = std::clamp(std::stof(num_edit_buf_), 0.85f, 2.2f);
        } else if (id == InputId::NumPadding) {
            config.padding = std::clamp(std::stoi(num_edit_buf_), 0, 48);
        } else if (id == InputId::NumBackdropBlur) {
            config.backdrop_blur = std::clamp(std::stof(num_edit_buf_), 0.0f, 60.0f);
            if (config.backdrop_blur > 0.0f && config.transparent_background && config.backdrop == BackdropStyle::None) {
                config.backdrop = BackdropStyle::Blur;
            }
        } else if (id == InputId::NumWinOpacity) {
            config.opacity = std::clamp(std::stof(num_edit_buf_) / 100.0f, 0.0f, 1.0f);
        } else if (id == InputId::NumScrollback) {
            config.scrollback_lines = std::clamp(std::stoi(num_edit_buf_), 0, 200000);
        } else if (id == InputId::NumKeepalive) {
            config.keepalive_interval_sec = std::clamp(std::stoi(num_edit_buf_), 0, 600);
        } else if (id == InputId::NumTimeout) {
            config.connect_timeout_sec = std::clamp(std::stoi(num_edit_buf_), 1, 120);
        } else if (id == InputId::NumBgOpacity) {
            config.background_opacity = std::clamp(std::stof(num_edit_buf_) / 100.0f, 0.0f, 1.0f);
        } else if (id == InputId::NumBgBrightness) {
            config.background_brightness = std::clamp(std::stof(num_edit_buf_) / 100.0f, 0.1f, 2.0f);
        } else if (id == InputId::NumBgBlur) {
            config.background_blur = std::clamp(std::stof(num_edit_buf_), 0.0f, 40.0f);
        }
        if (cb.on_config_changed) cb.on_config_changed();
    } catch (...) {
        // Ignore invalid partial input; keep existing config value
    }
}

bool SettingsView::on_mouse_down(
    float x,
    float y,
    AppConfig& config,
    ProfileStore& profiles,
    const SettingsCallbacks& cb) {
    hover_x_ = x;
    hover_y_ = y;

    const bool was_dropdown_open = dropdown_.open;

    // Search hits in reverse so top-most controls (open dropdown options & card buttons) match first
    for (auto it = hits_.rbegin(); it != hits_.rend(); ++it) {
        if (!pt_in_rect(x, y, it->rect)) continue;

        if (was_dropdown_open) {
            if (it->kind == HitKind::DropdownOption) {
                apply_dropdown_selection(dropdown_.dropdown_id, it->param, config, cb);
                return true;
            }
            if ((it->kind == HitKind::CycleEnum || it->kind == HitKind::EditorCycleAuth ||
                 it->kind == HitKind::EditorCycleJumpHost) &&
                it->param == dropdown_.dropdown_id) {
                dropdown_.open = false;
                return true;
            }
            dropdown_.open = false;
            return true;
        }

        // If user was editing a numeric field and clicked elsewhere, commit it first!
        if (is_numeric_input(focused_input_) &&
            !(it->kind == HitKind::FocusInput && static_cast<InputId>(it->param) == focused_input_)) {
            commit_numeric_edit(config, cb);
        }

        if (it->kind != HitKind::FocusInput) {
            focused_input_ = InputId::None;
        }
        if (it->kind != HitKind::HotkeyRecord) {
            recording_hotkey_key_.clear();
        }

        switch (it->kind) {
        case HitKind::Category:
            set_category(static_cast<SettingsCategory>(it->param));
            return true;

        case HitKind::FocusInput: {
            const auto target_id = static_cast<InputId>(it->param);
            if (is_numeric_input(target_id)) {
                if (focused_input_ != target_id) {
                    begin_numeric_edit(target_id, config);
                } else {
                    num_replace_on_type_ = false;
                }
            } else {
                focused_input_ = target_id;
            }
            return true;
        }

        case HitKind::ToggleBool:
            if (it->param == kToggleCursorBlink) config.cursor_blink = !config.cursor_blink;
            else if (it->param == kToggleCopyOnSelect) config.copy_on_select = !config.copy_on_select;
            else if (it->param == kToggleStrictHostKey) config.strict_host_key_checking = !config.strict_host_key_checking;
            else if (it->param == kToggleAllowOsc52) config.allow_osc52_clipboard = !config.allow_osc52_clipboard;
            else if (it->param == kToggleAutoRestoreSession) config.auto_restore_session = !config.auto_restore_session;
            else if (it->param == kToggleScrollOnPaste) config.scroll_on_paste = !config.scroll_on_paste;
            else if (it->param == kToggleTransparentBg) {
                config.transparent_background = !config.transparent_background;
                // Ensure transparency is immediately visible when turning it on from a near-opaque value
                if (config.transparent_background && config.opacity > 0.90f) {
                    config.opacity = (config.backdrop == BackdropStyle::Blur) ? 0.65f : 0.70f;
                }
            }
            else if (it->param == kToggleMuteBell) config.mute_bell = !config.mute_bell;
            if (cb.on_config_changed) cb.on_config_changed();
            return true;

        case HitKind::CycleEnum:
            open_dropdown_for(it->param, it->rect, config);
            return true;

        case HitKind::StepNumber:
            switch (it->param) {
            case kStepFontSizeDec:   config.font_size = std::clamp(config.font_size - 0.5f, 6.0f, 48.0f); break;
            case kStepFontSizeInc:   config.font_size = std::clamp(config.font_size + 0.5f, 6.0f, 48.0f); break;
            case kStepLineHeightDec: config.line_height = std::clamp(std::round((config.line_height - 0.05f) * 100.0f) / 100.0f, 0.85f, 2.2f); break;
            case kStepLineHeightInc: config.line_height = std::clamp(std::round((config.line_height + 0.05f) * 100.0f) / 100.0f, 0.85f, 2.2f); break;
            case kStepPaddingDec:    config.padding = std::clamp(config.padding - 2, 0, 48); break;
            case kStepPaddingInc:    config.padding = std::clamp(config.padding + 2, 0, 48); break;
            case kStepScrollbackDec: config.scrollback_lines = std::clamp(config.scrollback_lines - 2500, 1000, 200000); break;
            case kStepScrollbackInc: config.scrollback_lines = std::clamp(config.scrollback_lines + 2500, 1000, 200000); break;
            case kStepKeepaliveDec:  config.keepalive_interval_sec = std::clamp(config.keepalive_interval_sec - 5, 0, 600); break;
            case kStepKeepaliveInc:  config.keepalive_interval_sec = std::clamp(config.keepalive_interval_sec + 5, 0, 600); break;
            case kStepTimeoutDec:      config.connect_timeout_sec = std::clamp(config.connect_timeout_sec - 2, 2, 120); break;
            case kStepTimeoutInc:      config.connect_timeout_sec = std::clamp(config.connect_timeout_sec + 2, 2, 120); break;
            case kStepBgOpacityDec:    config.background_opacity = std::clamp(std::round((config.background_opacity - 0.05f) * 100.0f) / 100.0f, 0.0f, 1.0f); break;
            case kStepBgOpacityInc:    config.background_opacity = std::clamp(std::round((config.background_opacity + 0.05f) * 100.0f) / 100.0f, 0.0f, 1.0f); break;
            case kStepBgBrightnessDec: config.background_brightness = std::clamp(std::round((config.background_brightness - 0.10f) * 100.0f) / 100.0f, 0.1f, 2.0f); break;
            case kStepBgBrightnessInc: config.background_brightness = std::clamp(std::round((config.background_brightness + 0.10f) * 100.0f) / 100.0f, 0.1f, 2.0f); break;
            case kStepBgBlurDec:       config.background_blur = std::clamp(config.background_blur - 2.0f, 0.0f, 40.0f); break;
            case kStepBgBlurInc:       config.background_blur = std::clamp(config.background_blur + 2.0f, 0.0f, 40.0f); break;
            case kStepWinOpacityDec:   config.opacity = std::clamp(std::round((config.opacity - 0.05f) * 100.0f) / 100.0f, 0.0f, 1.0f); break;
            case kStepWinOpacityInc:   config.opacity = std::clamp(std::round((config.opacity + 0.05f) * 100.0f) / 100.0f, 0.0f, 1.0f); break;
            case kStepBackdropBlurDec: {
                const float step = (config.backdrop_blur <= 10.0f) ? 1.0f : 2.0f;
                config.backdrop_blur = std::clamp(config.backdrop_blur - step, 0.0f, 60.0f);
                if (config.backdrop_blur > 0.0f && config.transparent_background && config.backdrop == BackdropStyle::None) {
                    config.backdrop = BackdropStyle::Blur;
                }
                break;
            }
            case kStepBackdropBlurInc: {
                const float step = (config.backdrop_blur < 10.0f) ? 1.0f : 2.0f;
                config.backdrop_blur = std::clamp(config.backdrop_blur + step, 0.0f, 60.0f);
                if (config.backdrop_blur > 0.0f && config.transparent_background && config.backdrop == BackdropStyle::None) {
                    config.backdrop = BackdropStyle::Blur;
                }
                break;
            }
            default: break;
            }
            if (cb.on_config_changed) cb.on_config_changed();
            return true;

        case HitKind::ApplyTheme: {
            const auto& presets = theme_presets();
            if (it->param >= 0 && static_cast<size_t>(it->param) < presets.size()) {
                config.colors = presets[static_cast<size_t>(it->param)].palette;
                if (cb.on_config_changed) cb.on_config_changed();
            }
            return true;
        }

        case HitKind::ProfileConnect:
            if (it->param == 0) { // Direct click on Connect button (param==1 is card body -> double-click)
                if (const auto* p = profiles.find_by_id(it->str_param); p && cb.on_connect_profile) {
                    cb.on_connect_profile(*p);
                }
            }
            return true;

        case HitKind::ProfileEdit:
            if (const auto* p = profiles.find_by_id(it->str_param)) {
                begin_edit_profile(*p);
            }
            return true;

        case HitKind::ProfileDelete:
            if (profiles.remove(it->str_param)) {
                std::string err;
                (void)profiles.save(&err);
                set_toast("Profile deleted.");
            }
            return true;

        case HitKind::LaunchPowerShell:
            if (cb.on_connect_profile) cb.on_connect_profile(SshProfile::make_powershell());
            return true;

        case HitKind::LaunchCmd:
            if (cb.on_connect_profile) cb.on_connect_profile(SshProfile::make_cmd());
            return true;

        case HitKind::NewProfile:
            open_new_profile_editor();
            return true;

        case HitKind::ImportOpenSsh: {
            auto imported = ProfileStore::import_openssh_config();
            int added = 0;
            for (auto& p : imported) {
                if (!profiles.find_by_name(p.name)) {
                    profiles.upsert(std::move(p));
                    ++added;
                }
            }
            if (added > 0) {
                std::string err;
                (void)profiles.save(&err);
            }
            set_toast("Imported " + std::to_string(added) + " profile(s) from ~/.ssh/config.");
            return true;
        }

        case HitKind::EditorBack:
            editing_profile_ = false;
            ed_secret_.wipe();
            focused_input_ = InputId::None;
            toast_msg_.clear();
            return true;

        case HitKind::EditorCycleAuth:
            open_dropdown_for(kEnumAuthMethod, it->rect, config, &profiles);
            return true;

        case HitKind::EditorCycleJumpHost:
            open_dropdown_for(kEnumJumpHost, it->rect, config, &profiles);
            return true;

        case HitKind::DropdownOption:
            apply_dropdown_selection(dropdown_.dropdown_id, it->param, config, cb);
            return true;

        case HitKind::BrowseBgImage:
            if (cb.on_browse_image_file) {
                std::string chosen = cb.on_browse_image_file();
                if (!chosen.empty()) {
                    config.background_image = std::move(chosen);
                    if (cb.on_config_changed) cb.on_config_changed();
                }
            }
            return true;

        case HitKind::ClearBgImage:
            config.background_image.clear();
            if (cb.on_config_changed) cb.on_config_changed();
            return true;

        case HitKind::EditorToggleStrict:
            ed_strict_ = !ed_strict_;
            return true;

        case HitKind::EditorToggleForwardAgent:
            ed_forward_agent_ = !ed_forward_agent_;
            return true;

        case HitKind::EditorBrowseKey:
            if (cb.on_browse_key_file) {
                std::string chosen = cb.on_browse_key_file();
                if (!chosen.empty()) {
                    ed_key_path_ = std::move(chosen);
                    if (ed_auth_ == AuthMethod::Agent) ed_auth_ = AuthMethod::PublicKey;
                }
            }
            return true;

        case HitKind::EditorSave:
            (void)commit_editor(profiles, nullptr);
            return true;

        case HitKind::EditorSaveAndConnect: {
            SshProfile saved;
            if (commit_editor(profiles, &saved) && cb.on_connect_profile) {
                cb.on_connect_profile(saved);
            }
            return true;
        }

        case HitKind::OpenConfigFile:
            if (cb.on_open_config_file) cb.on_open_config_file();
            return true;

        case HitKind::OpenConfigFolder:
            if (cb.on_open_config_folder) cb.on_open_config_folder();
            return true;

        case HitKind::SessionSaveNew:
            if (cb.on_save_session) {
                if (cb.on_save_session(session_name_input_, {})) {
                    session_name_input_.clear();
                    focused_input_ = InputId::None;
                    set_toast("Workspace session saved.");
                } else {
                    set_toast("Open at least one SSH, PowerShell, or CMD tab first.");
                }
            }
            return true;

        case HitKind::SessionLaunch:
            if (it->param == 0 && cb.on_launch_session) {
                startup_chooser_ = false;
                cb.on_launch_session(it->str_param);
            }
            return true;

        case HitKind::SessionOverwrite:
            if (cb.on_save_session) {
                if (cb.on_save_session({}, it->str_param)) {
                    set_toast("Saved session updated with current workspace.");
                } else {
                    set_toast("Open at least one terminal tab to update this session.");
                }
            }
            return true;

        case HitKind::SessionToggleDefault:
            if (cb.on_toggle_default_session) {
                cb.on_toggle_default_session(it->str_param);
                set_toast("Updated default startup session.");
            }
            return true;

        case HitKind::SessionDelete:
            if (cb.on_delete_session) {
                cb.on_delete_session(it->str_param);
                set_toast("Saved session removed.");
            }
            return true;

        case HitKind::HotkeyRecord:
            hotkey_conflict_ = {};
            hotkey_status_msg_.clear();
            hotkey_status_is_warn_ = false;
            if (recording_hotkey_key_ == it->str_param) {
                recording_hotkey_key_.clear();
            } else {
                recording_hotkey_key_ = it->str_param;
            }
            return true;

        case HitKind::HotkeyConflictSwap:
            if (hotkey_conflict_.active) {
                config.keybinds[hotkey_conflict_.target_key] = hotkey_conflict_.new_chord;
                config.keybinds[hotkey_conflict_.conflict_key] = hotkey_conflict_.old_chord;
                hotkey_status_msg_ = "Swapped: " + hotkey_conflict_.target_label + " (" + hotkey_conflict_.new_chord +
                                     ") <-> " + hotkey_conflict_.conflict_label + " (" + hotkey_conflict_.old_chord + ").";
                hotkey_status_is_warn_ = false;
                hotkey_conflict_ = {};
                if (cb.on_config_changed) cb.on_config_changed();
            }
            return true;

        case HitKind::HotkeyConflictUnbindOther:
            if (hotkey_conflict_.active) {
                config.keybinds[hotkey_conflict_.target_key] = hotkey_conflict_.new_chord;
                config.keybinds[hotkey_conflict_.conflict_key].clear();
                hotkey_status_msg_ = "Assigned " + hotkey_conflict_.new_chord + " to \"" +
                                     hotkey_conflict_.target_label + "\" (unbound \"" + hotkey_conflict_.conflict_label + "\").";
                hotkey_status_is_warn_ = false;
                hotkey_conflict_ = {};
                if (cb.on_config_changed) cb.on_config_changed();
            }
            return true;

        case HitKind::HotkeyConflictCancel:
            hotkey_conflict_ = {};
            hotkey_status_msg_.clear();
            return true;

        case HitKind::HotkeyResetDefaults:
            config.keybinds = AppConfig{}.keybinds;
            recording_hotkey_key_.clear();
            hotkey_conflict_ = {};
            hotkey_status_msg_ = "Reset all hotkeys to defaults.";
            hotkey_status_is_warn_ = false;
            if (cb.on_config_changed) cb.on_config_changed();
            return true;

        case HitKind::AboutOpenGitHub:
            if (cb.on_open_url) cb.on_open_url(kRepoUrlW);
            return true;

        case HitKind::AboutCopySystemInfo:
            if (cb.on_copy_clipboard) {
                cb.on_copy_clipboard(build_system_info_clipboard_text());
                set_toast("Copied system & build info to clipboard.");
            }
            return true;
        }
    }

    if (is_numeric_input(focused_input_)) {
        commit_numeric_edit(config, cb);
    }
    recording_hotkey_key_.clear();
    dropdown_.open = false;
    focused_input_ = InputId::None;
    return true;
}

bool SettingsView::on_mouse_dblclick(
    float x,
    float y,
    const ProfileStore& profiles,
    const SettingsCallbacks& cb) {
    for (auto it = hits_.rbegin(); it != hits_.rend(); ++it) {
        if (!pt_in_rect(x, y, it->rect)) continue;
        if (it->kind == HitKind::ProfileConnect) {
            if (const auto* p = profiles.find_by_id(it->str_param); p && cb.on_connect_profile) {
                cb.on_connect_profile(*p);
                return true;
            }
        }
        if (it->kind == HitKind::SessionLaunch && cb.on_launch_session) {
            startup_chooser_ = false;
            cb.on_launch_session(it->str_param);
            return true;
        }
    }
    return false;
}

std::string* SettingsView::active_plain_input(AppConfig& config) noexcept {
    switch (focused_input_) {
    case InputId::ProfileSearch: return &search_query_;
    case InputId::SessionName:   return &session_name_input_;
    case InputId::ProfName:      return &ed_name_;
    case InputId::ProfHost:      return &ed_host_;
    case InputId::ProfPort:      return &ed_port_;
    case InputId::ProfUser:      return &ed_user_;
    case InputId::ProfKeyPath:   return &ed_key_path_;
    case InputId::ProfGroup:     return &ed_group_;
    case InputId::FontFamily:    return &config.font_family;
    case InputId::BgImagePath:   return &config.background_image;
    case InputId::NumFontSize:
    case InputId::NumLineHeight:
    case InputId::NumPadding:
    case InputId::NumBackdropBlur:
    case InputId::NumWinOpacity:
    case InputId::NumScrollback:
    case InputId::NumKeepalive:
    case InputId::NumTimeout:
    case InputId::NumBgOpacity:
    case InputId::NumBgBrightness:
    case InputId::NumBgBlur:     return &num_edit_buf_;
    default:                     return nullptr;
    }
}

bool SettingsView::on_keydown(
    UINT vk,
    bool ctrl,
    bool shift,
    bool alt,
    AppConfig& config,
    ProfileStore& profiles,
    const SettingsCallbacks& cb) {
    // 1. Live hotkey recording mode (intercepts all chords + runs smart conflict check)
    if (!recording_hotkey_key_.empty()) {
        if (is_modifier_vk(vk)) {
            return true; // Wait for non-modifier key
        }
        if (vk == VK_ESCAPE && !ctrl && !shift && !alt) {
            recording_hotkey_key_.clear();
            hotkey_status_msg_.clear();
            hotkey_status_is_warn_ = false;
            return true;
        }
        if ((vk == VK_BACK || vk == VK_DELETE) && !ctrl && !shift && !alt) {
            const std::string target = recording_hotkey_key_;
            config.keybinds[target].clear();
            recording_hotkey_key_.clear();
            hotkey_conflict_ = {};
            hotkey_status_msg_ = "Unbound \"" + hotkey_short_label(target) + "\".";
            hotkey_status_is_warn_ = false;
            if (cb.on_config_changed) cb.on_config_changed();
            return true;
        }

        const bool is_fn_key = (vk >= VK_F1 && vk <= VK_F12);
        if (!ctrl && !alt && !is_fn_key) {
            hotkey_status_msg_ = "Include Ctrl or Alt (or use F1-F12) so normal terminal typing isn't intercepted.";
            hotkey_status_is_warn_ = true;
            return true;
        }

        const std::string chord = format_keybind_chord(vk, ctrl, shift, alt);
        if (chord.empty()) {
            hotkey_status_msg_ = "Unsupported key for shortcut. Try another combination.";
            hotkey_status_is_warn_ = true;
            return true;
        }

        const ParsedChord parsed = parse_keybind_chord(chord);

        // Guard against built-in / OS reserved chords
        if (parsed.alt && !parsed.ctrl && !parsed.shift &&
            (parsed.vk == VK_LEFT || parsed.vk == VK_RIGHT || parsed.vk == VK_UP || parsed.vk == VK_DOWN)) {
            hotkey_status_msg_ = chord + " is reserved for built-in split-pane navigation (Alt+Arrows).";
            hotkey_status_is_warn_ = true;
            return true;
        }
        if (parsed.shift && !parsed.ctrl && !parsed.alt && (parsed.vk == VK_PRIOR || parsed.vk == VK_NEXT)) {
            hotkey_status_msg_ = chord + " is reserved for built-in scrollback page jump.";
            hotkey_status_is_warn_ = true;
            return true;
        }
        if (parsed.alt && !parsed.ctrl && !parsed.shift && parsed.vk == VK_F4) {
            hotkey_status_msg_ = "Alt+F4 is reserved by Windows to close the window.";
            hotkey_status_is_warn_ = true;
            return true;
        }

        // Smart conflict check: compare normalized ParsedChord against all other keybinds
        for (const auto& row : kHotkeyRows) {
            if (recording_hotkey_key_ == row.key) continue;
            auto it = config.keybinds.find(row.key);
            if (it == config.keybinds.end() || it->second.empty()) continue;
            if (parse_keybind_chord(it->second) == parsed) {
                hotkey_conflict_.active = true;
                hotkey_conflict_.target_key = recording_hotkey_key_;
                hotkey_conflict_.target_label = hotkey_short_label(recording_hotkey_key_);
                hotkey_conflict_.conflict_key = row.key;
                hotkey_conflict_.conflict_label = row.short_name;
                hotkey_conflict_.new_chord = chord;
                auto old_it = config.keybinds.find(recording_hotkey_key_);
                hotkey_conflict_.old_chord = (old_it != config.keybinds.end()) ? old_it->second : "";
                recording_hotkey_key_.clear();
                hotkey_status_msg_.clear();
                hotkey_status_is_warn_ = false;
                return true;
            }
        }

        // No conflict -> apply & persist immediately
        const std::string target = recording_hotkey_key_;
        config.keybinds[target] = chord;
        recording_hotkey_key_.clear();
        hotkey_conflict_ = {};
        hotkey_status_msg_ = "Updated \"" + hotkey_short_label(target) + "\" to " + chord + ".";
        hotkey_status_is_warn_ = false;
        if (cb.on_config_changed) cb.on_config_changed();
        return true;
    }

    if (vk == VK_ESCAPE) {
        if (hotkey_conflict_.active) {
            hotkey_conflict_ = {};
            return true;
        }
        if (dropdown_.open) {
            dropdown_.open = false;
            return true;
        }
        if (focused_input_ != InputId::None) {
            focused_input_ = InputId::None;
            return true;
        }
        if (editing_profile_) {
            editing_profile_ = false;
            ed_secret_.wipe();
            return true;
        }
        return false;
    }

    if (dropdown_.open && !dropdown_.options.empty()) {
        if (vk == VK_UP) {
            const int n = static_cast<int>(dropdown_.options.size());
            dropdown_.selected_index = (dropdown_.selected_index + n - 1) % n;
            return true;
        }
        if (vk == VK_DOWN) {
            const int n = static_cast<int>(dropdown_.options.size());
            dropdown_.selected_index = (dropdown_.selected_index + 1) % n;
            return true;
        }
        if (vk == VK_RETURN) {
            apply_dropdown_selection(dropdown_.dropdown_id, dropdown_.selected_index, config, cb);
            return true;
        }
    }

    if (vk == VK_TAB && editing_profile_) {
        static constexpr InputId kOrder[] = {
            InputId::ProfName, InputId::ProfHost, InputId::ProfPort,
            InputId::ProfUser, InputId::ProfKeyPath, InputId::ProfGroup, InputId::ProfSecret
        };
        int idx = -1;
        for (int i = 0; i < 7; ++i) {
            if (kOrder[i] == focused_input_) { idx = i; break; }
        }
        idx = (idx < 0) ? 0 : (shift ? (idx + 6) % 7 : (idx + 1) % 7);
        focused_input_ = kOrder[idx];
        return true;
    }

    if (focused_input_ == InputId::None) return false;

    if (vk == VK_RETURN) {
        if (is_numeric_input(focused_input_)) {
            commit_numeric_edit(config, cb);
            return true;
        }
        if (focused_input_ == InputId::SessionName) {
            if (cb.on_save_session) {
                if (cb.on_save_session(session_name_input_, {})) {
                    session_name_input_.clear();
                    focused_input_ = InputId::None;
                    set_toast("Workspace session saved.");
                } else {
                    set_toast("Open at least one SSH, PowerShell, or CMD tab first.");
                }
            }
            return true;
        }
        if (focused_input_ == InputId::FontFamily || focused_input_ == InputId::BgImagePath) {
            focused_input_ = InputId::None;
            if (cb.on_config_changed) cb.on_config_changed();
            return true;
        }
        if (editing_profile_) {
            SshProfile saved;
            if (commit_editor(profiles, &saved) && cb.on_connect_profile) {
                cb.on_connect_profile(saved);
            }
            return true;
        }
        return true;
    }

    if (vk == VK_BACK) {
        if (is_numeric_input(focused_input_) && num_replace_on_type_) {
            num_edit_buf_.clear();
            num_replace_on_type_ = false;
            return true;
        }
        if (focused_input_ == InputId::ProfSecret) {
            ed_secret_.pop_back_utf8();
            return true;
        }
        if (std::string* dst = active_plain_input(config); dst && !dst->empty()) {
            // Pop complete UTF-8 codepoint
            while (!dst->empty() && (static_cast<uint8_t>(dst->back()) & 0xC0u) == 0x80u) {
                dst->pop_back();
            }
            if (!dst->empty()) dst->pop_back();
            return true;
        }
        return true;
    }

    if (ctrl && vk == 'V' && cb.on_read_clipboard) {
        std::string clip = cb.on_read_clipboard();
        // Strip newlines for single-line fields
        clip.erase(std::remove_if(clip.begin(), clip.end(), [](char c) { return c == '\r' || c == '\n'; }), clip.end());
        if (is_numeric_input(focused_input_)) {
            if (num_replace_on_type_) {
                num_edit_buf_.clear();
                num_replace_on_type_ = false;
            }
            const bool allow_dot = is_float_input(focused_input_);
            for (char c : clip) {
                if (c >= '0' && c <= '9') num_edit_buf_.push_back(c);
                else if (allow_dot && c == '.' && num_edit_buf_.find('.') == std::string::npos) num_edit_buf_.push_back('.');
            }
            return true;
        }
        if (focused_input_ == InputId::ProfSecret) {
            ed_secret_.append(clip);
            crypto::secure_wipe(clip.data(), clip.capacity());
            return true;
        }
        if (std::string* dst = active_plain_input(config)) {
            *dst += clip;
            return true;
        }
    }

    if (ctrl && vk == 'A') {
        if (is_numeric_input(focused_input_)) {
            num_replace_on_type_ = true;
        }
        return true;
    }

    return true;
}

bool SettingsView::on_char(
    wchar_t ch,
    AppConfig& config,
    ProfileStore&,
    const SettingsCallbacks&) {
    if (focused_input_ == InputId::None || ch < 0x20 || ch == 0x7F) return false;

    if (focused_input_ == InputId::ProfPort && (ch < L'0' || ch > L'9')) {
        return true;
    }

    if (is_numeric_input(focused_input_)) {
        const bool allow_dot = is_float_input(focused_input_);
        const bool is_digit = (ch >= L'0' && ch <= L'9');
        const bool is_dot = allow_dot && (ch == L'.' || ch == L',');
        if (!is_digit && !is_dot) return true;
        if (num_replace_on_type_) {
            num_edit_buf_.clear();
            num_replace_on_type_ = false;
        }
        if (is_dot) {
            if (num_edit_buf_.find('.') == std::string::npos && num_edit_buf_.size() < 12) {
                num_edit_buf_.push_back('.');
            }
        } else if (num_edit_buf_.size() < 12) {
            num_edit_buf_.push_back(static_cast<char>(ch));
        }
        return true;
    }

    std::string utf8;
    append_utf8(utf8, static_cast<uint32_t>(ch));

    if (focused_input_ == InputId::ProfSecret) {
        ed_secret_.append(utf8);
        crypto::secure_wipe(utf8.data(), utf8.capacity());
        return true;
    }
    if (std::string* dst = active_plain_input(config)) {
        if (dst->size() < 260) {
            *dst += utf8;
        }
        return true;
    }
    return false;
}

} // namespace zt::ui
