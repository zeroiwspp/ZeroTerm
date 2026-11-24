#include "ui/profile_dialog.hpp"
#include "core/utf8.hpp"
#include "crypto/cng.hpp"
#include "resource.h"

#include <d2d1.h>
#include <dwrite.h>
#include <dwmapi.h>
#include <windowsx.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <string>

namespace zt::ui {

namespace {

constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
constexpr DWORD kDwmwaWindowCornerPreference = 33;
constexpr DWORD kDwmwaBorderColor = 34;
constexpr DWORD kDwmwaCaptionColor = 35;
constexpr DWORD kDwmwaTextColor = 36;
constexpr DWORD kDwmwcpRound = 2;

constexpr UINT_PTR kCaretTimerId = 1;

template <typename T>
class ComPtr {
public:
    ComPtr() = default;
    ~ComPtr() { reset(); }
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;

    T* get() const noexcept { return ptr_; }
    T* operator->() const noexcept { return ptr_; }
    T** put() noexcept { reset(); return &ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    void reset() noexcept {
        if (ptr_) {
            ptr_->Release();
            ptr_ = nullptr;
        }
    }

private:
    T* ptr_ = nullptr;
};

D2D1_COLOR_F to_d2d(Color c, float alpha = 1.0f) noexcept {
    return D2D1::ColorF(
        static_cast<float>(c.r) / 255.0f,
        static_cast<float>(c.g) / 255.0f,
        static_cast<float>(c.b) / 255.0f,
        (static_cast<float>(c.a) / 255.0f) * alpha);
}

COLORREF to_colorref(Color c) noexcept {
    return RGB(c.r, c.g, c.b);
}

bool pt_in_rect(float x, float y, D2D1_RECT_F r) noexcept {
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
}

void apply_dark_window_chrome(HWND hwnd, const ColorPalette& colors) noexcept {
    BOOL dark = TRUE;
    (void)DwmSetWindowAttribute(hwnd, kDwmwaUseImmersiveDarkMode, &dark, sizeof(dark));

    DWORD corner = kDwmwcpRound;
    (void)DwmSetWindowAttribute(hwnd, kDwmwaWindowCornerPreference, &corner, sizeof(corner));

    COLORREF cap = to_colorref(colors.tab_bar_bg);
    (void)DwmSetWindowAttribute(hwnd, kDwmwaCaptionColor, &cap, sizeof(cap));

    COLORREF txt = to_colorref(colors.foreground);
    (void)DwmSetWindowAttribute(hwnd, kDwmwaTextColor, &txt, sizeof(txt));

    COLORREF border = RGB(
        static_cast<BYTE>(std::min(255, static_cast<int>(colors.tab_bar_bg.r) + 26)),
        static_cast<BYTE>(std::min(255, static_cast<int>(colors.tab_bar_bg.g) + 26)),
        static_cast<BYTE>(std::min(255, static_cast<int>(colors.tab_bar_bg.b) + 32)));
    (void)DwmSetWindowAttribute(hwnd, kDwmwaBorderColor, &border, sizeof(border));
}

UINT window_dpi(HWND hwnd) noexcept {
    const UINT d = GetDpiForWindow(hwnd);
    return d ? d : 96u;
}

void size_and_center_over_owner(HWND hwnd, HWND owner, int client_dip_w, int client_dip_h) noexcept {
    const UINT dpi = window_dpi(hwnd);
    const int cw = MulDiv(client_dip_w, static_cast<int>(dpi), 96);
    const int ch = MulDiv(client_dip_h, static_cast<int>(dpi), 96);

    RECT adj{0, 0, cw, ch};
    const DWORD style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE));
    const DWORD ex_style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_EXSTYLE));
    AdjustWindowRectExForDpi(&adj, style, FALSE, ex_style, dpi);

    const int ww = adj.right - adj.left;
    const int wh = adj.bottom - adj.top;

    RECT work{};
    HMONITOR mon = MonitorFromWindow(owner ? owner : hwnd, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(mon, &mi)) {
        work = mi.rcWork;
    } else {
        work = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
    }

    int x = work.left + ((work.right - work.left) - ww) / 2;
    int y = work.top + ((work.bottom - work.top) - wh) / 2;
    RECT orc{};
    if (owner && GetWindowRect(owner, &orc)) {
        x = orc.left + ((orc.right - orc.left) - ww) / 2;
        y = orc.top + ((orc.bottom - orc.top) - wh) / 2;
    }

    x = std::clamp(x, static_cast<int>(work.left), std::max(static_cast<int>(work.left), static_cast<int>(work.right) - ww));
    y = std::clamp(y, static_cast<int>(work.top), std::max(static_cast<int>(work.top), static_cast<int>(work.bottom) - wh));

    SetWindowPos(hwnd, nullptr, x, y, ww, wh, SWP_NOZORDER);
}

void run_modal_loop(HWND dlg, HWND owner, bool& running) {
    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(dlg, SW_SHOW);
    UpdateWindow(dlg);
    SetForegroundWindow(dlg);
    SetFocus(dlg);

    MSG msg{};
    while (running && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (owner) {
        EnableWindow(owner, TRUE);
        SetForegroundWindow(owner);
    }
    DestroyWindow(dlg);
}

std::string read_clipboard_utf8(HWND hwnd) {
    if (!OpenClipboard(hwnd)) return {};
    std::string result;
    if (HANDLE h = GetClipboardData(CF_UNICODETEXT)) {
        if (const auto* wptr = static_cast<const wchar_t*>(GlobalLock(h))) {
            result = wide_to_utf8(wptr);
            GlobalUnlock(h);
        }
    }
    CloseClipboard();
    return result;
}

struct D2DResources {
    ComPtr<ID2D1Factory> d2d;
    ComPtr<IDWriteFactory> dwrite;
    ComPtr<ID2D1HwndRenderTarget> rt;
    ComPtr<ID2D1SolidColorBrush> brush;
    ComPtr<IDWriteTextFormat> fmt_title;
    ComPtr<IDWriteTextFormat> fmt_body;
    ComPtr<IDWriteTextFormat> fmt_bold;
    ComPtr<IDWriteTextFormat> fmt_small;
    ComPtr<IDWriteTextFormat> fmt_mono;
    ComPtr<IDWriteTextFormat> fmt_btn;

    bool init(HWND hwnd) {
        if (!d2d) {
            if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, d2d.put()))) return false;
        }
        if (!dwrite) {
            if (FAILED(DWriteCreateFactory(
                    DWRITE_FACTORY_TYPE_SHARED,
                    __uuidof(IDWriteFactory),
                    reinterpret_cast<IUnknown**>(dwrite.put())))) {
                return false;
            }
            auto make_fmt = [&](const wchar_t* family, DWRITE_FONT_WEIGHT weight, float sz,
                                DWRITE_TEXT_ALIGNMENT halign, DWRITE_PARAGRAPH_ALIGNMENT valign,
                                DWRITE_WORD_WRAPPING wrap, ComPtr<IDWriteTextFormat>& out) {
                if (SUCCEEDED(dwrite->CreateTextFormat(
                        family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL,
                        DWRITE_FONT_STRETCH_NORMAL, sz, L"", out.put()))) {
                    out->SetTextAlignment(halign);
                    out->SetParagraphAlignment(valign);
                    out->SetWordWrapping(wrap);
                }
            };
            make_fmt(L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 14.5f,
                     DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                     DWRITE_WORD_WRAPPING_WRAP, fmt_title);
            make_fmt(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 12.5f,
                     DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                     DWRITE_WORD_WRAPPING_WRAP, fmt_body);
            make_fmt(L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 12.0f,
                     DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                     DWRITE_WORD_WRAPPING_NO_WRAP, fmt_bold);
            make_fmt(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 11.5f,
                     DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                     DWRITE_WORD_WRAPPING_WRAP, fmt_small);
            make_fmt(L"Consolas", DWRITE_FONT_WEIGHT_NORMAL, 12.0f,
                     DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                     DWRITE_WORD_WRAPPING_CHARACTER, fmt_mono);
            make_fmt(L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 12.5f,
                     DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                     DWRITE_WORD_WRAPPING_NO_WRAP, fmt_btn);
        }
        return ensure_rt(hwnd);
    }

    bool ensure_rt(HWND hwnd) {
        if (rt) return true;
        RECT rc{};
        GetClientRect(hwnd, &rc);
        const UINT32 pw = static_cast<UINT32>(std::max<LONG>(1, rc.right - rc.left));
        const UINT32 ph = static_cast<UINT32>(std::max<LONG>(1, rc.bottom - rc.top));
        const float dpi = static_cast<float>(window_dpi(hwnd));

        D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties();
        props.dpiX = dpi;
        props.dpiY = dpi;
        if (FAILED(d2d->CreateHwndRenderTarget(
                props,
                D2D1::HwndRenderTargetProperties(hwnd, D2D1::SizeU(pw, ph)),
                rt.put()))) {
            return false;
        }
        rt->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
        if (FAILED(rt->CreateSolidColorBrush(D2D1::ColorF(1, 1, 1, 1), brush.put()))) {
            rt.reset();
            return false;
        }
        return true;
    }

    void resize(HWND hwnd) {
        if (!rt) return;
        RECT rc{};
        GetClientRect(hwnd, &rc);
        const UINT32 pw = static_cast<UINT32>(std::max<LONG>(1, rc.right - rc.left));
        const UINT32 ph = static_cast<UINT32>(std::max<LONG>(1, rc.bottom - rc.top));
        (void)rt->Resize(D2D1::SizeU(pw, ph));
    }

    void discard_rt() noexcept {
        brush.reset();
        rt.reset();
    }
};

enum class ButtonTone {
    Secondary,
    Primary,
    Danger,
};

void draw_modern_button(
    ID2D1RenderTarget* rt,
    ID2D1SolidColorBrush* brush,
    IDWriteTextFormat* fmt,
    D2D1_RECT_F rc,
    const wchar_t* label,
    ButtonTone tone,
    bool hovered,
    bool focused,
    const ColorPalette& colors) {
    if (tone == ButtonTone::Primary) {
        brush->SetColor(to_d2d(colors.accent, hovered ? 1.0f : 0.88f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush);
        if (focused) {
            brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.55f));
            rt->DrawRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush, 1.5f);
        }
        brush->SetColor(D2D1::ColorF(0.05f, 0.07f, 0.10f, 1.0f));
    } else if (tone == ButtonTone::Danger) {
        brush->SetColor(D2D1::ColorF(0.95f, 0.34f, 0.34f, hovered ? 0.28f : 0.15f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush);
        brush->SetColor(D2D1::ColorF(1.0f, 0.45f, 0.42f, focused ? 0.85f : 0.45f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush, focused ? 1.5f : 1.0f);
        brush->SetColor(D2D1::ColorF(1.0f, 0.62f, 0.58f, 1.0f));
    } else {
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, hovered ? 0.12f : 0.06f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush);
        brush->SetColor(focused ? to_d2d(colors.accent, 0.85f)
                                : D2D1::ColorF(1.0f, 1.0f, 1.0f, hovered ? 0.24f : 0.14f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(rc, 6.0f, 6.0f), brush, focused ? 1.5f : 1.0f);
        brush->SetColor(to_d2d(colors.foreground));
    }

    rt->DrawTextW(label, static_cast<UINT32>(std::wcslen(label)), fmt, rc, brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

// ============================================================================
// 1. Sleek Dark Host Key Verification Dialog
// ============================================================================
struct HostKeyDlgState {
    const HostKeyInfo* info = nullptr;
    ColorPalette colors{};
    D2DResources gfx;

    bool running = true;
    bool trusted = false;
    bool focus_trust = false; // Always default to Cancel for safety (prevents accidental Enter on MITM)
    float hover_x = -1.0f;
    float hover_y = -1.0f;

    D2D1_RECT_F btn_trust{};
    D2D1_RECT_F btn_cancel{};

    void render(HWND hwnd) {
        if (!gfx.ensure_rt(hwnd)) return;
        auto* rt = gfx.rt.get();
        auto* br = gfx.brush.get();
        const auto sz = rt->GetSize();
        const float w = sz.width;
        const float h = sz.height;
        const bool is_changed = (info->status == HostKeyStatus::Changed);

        rt->BeginDraw();
        rt->Clear(to_d2d(colors.background));

        // Top subtle hairline separator below native dark caption
        br->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.06f));
        rt->FillRectangle(D2D1::RectF(0.0f, 0.0f, w, 1.0f), br);

        // Left status icon badge (36x36)
        const float pad = 20.0f;
        const D2D1_RECT_F icon_rc = D2D1::RectF(pad, 20.0f, pad + 36.0f, 56.0f);
        const float icx = (icon_rc.left + icon_rc.right) * 0.5f;
        const float icy = (icon_rc.top + icon_rc.bottom) * 0.5f;

        if (is_changed) {
            br->SetColor(D2D1::ColorF(0.95f, 0.34f, 0.34f, 0.18f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(icon_rc, 8.0f, 8.0f), br);
            br->SetColor(D2D1::ColorF(1.0f, 0.46f, 0.43f, 0.95f));
            rt->DrawRoundedRectangle(D2D1::RoundedRect(icon_rc, 8.0f, 8.0f), br, 1.1f);
            // Vector warning triangle + exclamation
            rt->DrawLine(D2D1::Point2F(icx, icy - 9.0f), D2D1::Point2F(icx + 9.5f, icy + 8.0f), br, 1.6f);
            rt->DrawLine(D2D1::Point2F(icx + 9.5f, icy + 8.0f), D2D1::Point2F(icx - 9.5f, icy + 8.0f), br, 1.6f);
            rt->DrawLine(D2D1::Point2F(icx - 9.5f, icy + 8.0f), D2D1::Point2F(icx, icy - 9.0f), br, 1.6f);
            rt->DrawLine(D2D1::Point2F(icx, icy - 3.0f), D2D1::Point2F(icx, icy + 2.5f), br, 1.8f);
            rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(icx, icy + 5.5f), 1.1f, 1.1f), br);
        } else {
            br->SetColor(to_d2d(colors.accent, 0.16f));
            rt->FillRoundedRectangle(D2D1::RoundedRect(icon_rc, 8.0f, 8.0f), br);
            br->SetColor(to_d2d(colors.accent, 0.95f));
            rt->DrawRoundedRectangle(D2D1::RoundedRect(icon_rc, 8.0f, 8.0f), br, 1.1f);
            // Clean minimalist key icon
            rt->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(icx - 4.0f, icy), 4.5f, 4.5f), br, 1.6f);
            rt->DrawLine(D2D1::Point2F(icx + 0.5f, icy), D2D1::Point2F(icx + 9.5f, icy), br, 1.6f);
            rt->DrawLine(D2D1::Point2F(icx + 6.0f, icy), D2D1::Point2F(icx + 6.0f, icy + 3.5f), br, 1.6f);
            rt->DrawLine(D2D1::Point2F(icx + 9.0f, icy), D2D1::Point2F(icx + 9.0f, icy + 3.5f), br, 1.6f);
        }

        // Title & subtitle
        const float tx = icon_rc.right + 14.0f;
        if (is_changed) {
            br->SetColor(D2D1::ColorF(1.0f, 0.52f, 0.48f, 1.0f));
            const wchar_t* hdr = L"Remote host identification has changed!";
            rt->DrawTextW(hdr, static_cast<UINT32>(std::wcslen(hdr)), gfx.fmt_title.get(),
                          D2D1::RectF(tx, 18.0f, w - pad, 40.0f), br);
            br->SetColor(to_d2d(colors.tab_inactive_fg));
            const wchar_t* sub = L"Possible man-in-the-middle attack or regenerated server key.";
            rt->DrawTextW(sub, static_cast<UINT32>(std::wcslen(sub)), gfx.fmt_small.get(),
                          D2D1::RectF(tx, 39.0f, w - pad, 58.0f), br);
        } else {
            br->SetColor(to_d2d(colors.foreground));
            const std::wstring hdr = L"The authenticity of '" + utf8_to_wide(info->host) + L":" +
                                     std::to_wstring(info->port) + L"' can't be established.";
            rt->DrawTextW(hdr.c_str(), static_cast<UINT32>(hdr.size()), gfx.fmt_title.get(),
                          D2D1::RectF(tx, 17.0f, w - pad, 42.0f), br, D2D1_DRAW_TEXT_OPTIONS_CLIP);
            br->SetColor(to_d2d(colors.tab_inactive_fg));
            const wchar_t* sub = L"Verify the server fingerprint below before trusting this host.";
            rt->DrawTextW(sub, static_cast<UINT32>(std::wcslen(sub)), gfx.fmt_small.get(),
                          D2D1::RectF(tx, 39.0f, w - pad, 58.0f), br);
        }

        // Structured host-key fingerprint card
        const float card_top = 72.0f;
        const float card_h = 98.0f;
        const D2D1_RECT_F card = D2D1::RectF(pad, card_top, w - pad, card_top + card_h);
        br->SetColor(to_d2d(colors.tab_bar_bg, 0.96f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(card, 7.0f, 7.0f), br);
        br->SetColor(is_changed ? D2D1::ColorF(1.0f, 0.42f, 0.40f, 0.30f)
                                : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.09f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(card, 7.0f, 7.0f), br, 1.0f);

        const float lbl_x = card.left + 14.0f;
        const float val_x = card.left + 104.0f;
        const float val_r = card.right - 14.0f;

        auto draw_kv = [&](float ry, float rh, const wchar_t* label, const std::wstring& value, D2D1_COLOR_F vcol) {
            br->SetColor(to_d2d(colors.tab_inactive_fg));
            rt->DrawTextW(label, static_cast<UINT32>(std::wcslen(label)), gfx.fmt_bold.get(),
                          D2D1::RectF(lbl_x, ry, val_x - 8.0f, ry + rh), br);
            br->SetColor(vcol);
            rt->DrawTextW(value.c_str(), static_cast<UINT32>(value.size()), gfx.fmt_mono.get(),
                          D2D1::RectF(val_x, ry, val_r, ry + rh), br, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        };

        const std::wstring host_val = utf8_to_wide(info->host) + L":" + std::to_wstring(info->port);
        const std::wstring type_val = utf8_to_wide(info->key_type);
        const std::wstring fp_val = utf8_to_wide(info->sha256_fingerprint);

        draw_kv(card_top + 10.0f, 22.0f, L"Host", host_val, to_d2d(colors.foreground));
        draw_kv(card_top + 34.0f, 22.0f, L"Key Type", type_val, to_d2d(colors.foreground));
        draw_kv(card_top + 58.0f, 30.0f, L"Fingerprint", fp_val,
                is_changed ? D2D1::ColorF(1.0f, 0.62f, 0.58f, 1.0f) : to_d2d(colors.accent));

        // Confirmation message below card
        const float msg_y = card.bottom + 14.0f;
        br->SetColor(to_d2d(colors.foreground, 0.90f));
        const wchar_t* q = is_changed
            ? L"Someone could be eavesdropping on your connection. Do you still want to continue? (Recommended: Cancel)"
            : L"Are you sure you want to trust and save this host key to known_hosts?";
        rt->DrawTextW(q, static_cast<UINT32>(std::wcslen(q)), gfx.fmt_body.get(),
                      D2D1::RectF(pad, msg_y, w - pad, h - 60.0f), br);

        // Footer bar with subtle divider + sleek rounded buttons
        const float footer_y = h - 54.0f;
        br->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.06f));
        rt->FillRectangle(D2D1::RectF(0.0f, footer_y, w, footer_y + 1.0f), br);

        const float by0 = footer_y + 11.0f;
        const float by1 = by0 + 32.0f;

        if (is_changed) {
            // Danger on left, safe Cancel (primary) on right
            btn_cancel = D2D1::RectF(w - pad - 96.0f, by0, w - pad, by1);
            btn_trust = D2D1::RectF(btn_cancel.left - 146.0f, by0, btn_cancel.left - 10.0f, by1);
            draw_modern_button(rt, br, gfx.fmt_btn.get(), btn_trust, L"Continue Anyway",
                               ButtonTone::Danger, pt_in_rect(hover_x, hover_y, btn_trust), focus_trust, colors);
            draw_modern_button(rt, br, gfx.fmt_btn.get(), btn_cancel, L"Cancel",
                               ButtonTone::Primary, pt_in_rect(hover_x, hover_y, btn_cancel), !focus_trust, colors);
        } else {
            btn_trust = D2D1::RectF(w - pad - 118.0f, by0, w - pad, by1);
            btn_cancel = D2D1::RectF(btn_trust.left - 96.0f, by0, btn_trust.left - 10.0f, by1);
            draw_modern_button(rt, br, gfx.fmt_btn.get(), btn_cancel, L"Cancel",
                               ButtonTone::Secondary, pt_in_rect(hover_x, hover_y, btn_cancel), !focus_trust, colors);
            draw_modern_button(rt, br, gfx.fmt_btn.get(), btn_trust, L"Trust & Save",
                               ButtonTone::Primary, pt_in_rect(hover_x, hover_y, btn_trust), focus_trust, colors);
        }

        if (rt->EndDraw() == D2DERR_RECREATE_TARGET) {
            gfx.discard_rt();
        }
    }
};

LRESULT CALLBACK host_key_dlg_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = reinterpret_cast<HostKeyDlgState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_CREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
        st = static_cast<HostKeyDlgState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        return 0;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wp, lp);

    switch (msg) {
    case WM_ERASEBKGND:
        return 1;
    case WM_SIZE:
        st->gfx.resize(hwnd);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        BeginPaint(hwnd, &ps);
        st->render(hwnd);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_MOUSEMOVE: {
        const float scale = static_cast<float>(window_dpi(hwnd)) / 96.0f;
        st->hover_x = static_cast<float>(GET_X_LPARAM(lp)) / scale;
        st->hover_y = static_cast<float>(GET_Y_LPARAM(lp)) / scale;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            const bool over_btn =
                pt_in_rect(st->hover_x, st->hover_y, st->btn_trust) ||
                pt_in_rect(st->hover_x, st->hover_y, st->btn_cancel);
            SetCursor(LoadCursorW(nullptr, over_btn ? IDC_HAND : IDC_ARROW));
            return TRUE;
        }
        break;
    case WM_LBUTTONUP: {
        const float scale = static_cast<float>(window_dpi(hwnd)) / 96.0f;
        const float x = static_cast<float>(GET_X_LPARAM(lp)) / scale;
        const float y = static_cast<float>(GET_Y_LPARAM(lp)) / scale;
        if (pt_in_rect(x, y, st->btn_trust)) {
            st->trusted = true;
            st->running = false;
        } else if (pt_in_rect(x, y, st->btn_cancel)) {
            st->trusted = false;
            st->running = false;
        }
        return 0;
    }
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) {
            st->trusted = false;
            st->running = false;
            return 0;
        }
        if (wp == VK_TAB || wp == VK_LEFT || wp == VK_RIGHT) {
            st->focus_trust = !st->focus_trust;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        if (wp == VK_RETURN || wp == VK_SPACE) {
            st->trusted = st->focus_trust;
            st->running = false;
            return 0;
        }
        return 0;
    case WM_CLOSE:
        st->trusted = false;
        st->running = false;
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// ============================================================================
// 2. Sleek Dark Secret / Password / Passphrase Prompt Dialog
// ============================================================================
struct SecretDlgState {
    std::wstring message;
    bool allow_remember = false;
    ColorPalette colors{};
    D2DResources gfx;

    bool running = true;
    bool accepted = false;
    bool remember = false;
    bool select_all = false;
    bool caret_on = true;
    SecureString secret;

    float hover_x = -1.0f;
    float hover_y = -1.0f;

    D2D1_RECT_F input_rc{};
    D2D1_RECT_F chk_row_rc{};
    D2D1_RECT_F btn_ok{};
    D2D1_RECT_F btn_cancel{};

    void render(HWND hwnd) {
        if (!gfx.ensure_rt(hwnd)) return;
        auto* rt = gfx.rt.get();
        auto* br = gfx.brush.get();
        const auto sz = rt->GetSize();
        const float w = sz.width;
        const float h = sz.height;
        const float pad = 20.0f;

        rt->BeginDraw();
        rt->Clear(to_d2d(colors.background));

        // Top subtle hairline separator
        br->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.06f));
        rt->FillRectangle(D2D1::RectF(0.0f, 0.0f, w, 1.0f), br);

        // Prompt message
        br->SetColor(to_d2d(colors.foreground));
        rt->DrawTextW(message.c_str(), static_cast<UINT32>(message.size()), gfx.fmt_body.get(),
                      D2D1::RectF(pad, 18.0f, w - pad, 62.0f), br, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        // Dark rounded password input field (ZeroTerm style)
        input_rc = D2D1::RectF(pad, 66.0f, w - pad, 102.0f);
        br->SetColor(D2D1::ColorF(0.04f, 0.05f, 0.07f, 0.96f));
        rt->FillRoundedRectangle(D2D1::RoundedRect(input_rc, 6.0f, 6.0f), br);
        br->SetColor(to_d2d(colors.accent, 0.90f));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(input_rc, 6.0f, 6.0f), br, 1.5f);

        const D2D1_RECT_F txt_rc = D2D1::RectF(input_rc.left + 12.0f, input_rc.top, input_rc.right - 12.0f, input_rc.bottom);
        if (secret.empty()) {
            br->SetColor(to_d2d(colors.tab_inactive_fg, 0.65f));
            const wchar_t* ph = L"Enter secret...";
            rt->DrawTextW(ph, static_cast<UINT32>(std::wcslen(ph)), gfx.fmt_small.get(), txt_rc, br);
            if (caret_on) {
                br->SetColor(to_d2d(colors.accent));
                rt->FillRectangle(D2D1::RectF(txt_rc.left, input_rc.top + 9.0f, txt_rc.left + 1.5f, input_rc.bottom - 9.0f), br);
            }
        } else {
            // Count UTF-8 codepoints for accurate dot count
            size_t cp_count = 0;
            for (char c : secret.view()) {
                if ((static_cast<uint8_t>(c) & 0xC0u) != 0x80u) ++cp_count;
            }
            const size_t shown = std::min<size_t>(cp_count, 42);
            std::wstring dots(shown, L'•');
            if (select_all) {
                br->SetColor(to_d2d(colors.selection_bg, 0.75f));
                rt->FillRoundedRectangle(
                    D2D1::RoundedRect(D2D1::RectF(txt_rc.left - 3.0f, input_rc.top + 6.0f, txt_rc.right, input_rc.bottom - 6.0f), 3.0f, 3.0f),
                    br);
            } else if (caret_on) {
                dots.push_back(L'|');
            }
            br->SetColor(to_d2d(colors.foreground));
            rt->DrawTextW(dots.c_str(), static_cast<UINT32>(dots.size()), gfx.fmt_mono.get(),
                          txt_rc, br, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        }

        // Optional remember checkbox
        if (allow_remember) {
            const float cy = 116.0f;
            chk_row_rc = D2D1::RectF(pad, cy, w - pad, cy + 24.0f);
            const D2D1_RECT_F box = D2D1::RectF(pad, cy + 4.0f, pad + 16.0f, cy + 20.0f);
            const bool hov = pt_in_rect(hover_x, hover_y, chk_row_rc);
            if (remember) {
                br->SetColor(to_d2d(colors.accent));
                rt->FillRoundedRectangle(D2D1::RoundedRect(box, 4.0f, 4.0f), br);
                br->SetColor(D2D1::ColorF(0.05f, 0.07f, 0.10f, 1.0f));
                rt->DrawLine(D2D1::Point2F(box.left + 3.5f, box.top + 8.0f), D2D1::Point2F(box.left + 6.8f, box.top + 11.5f), br, 1.8f);
                rt->DrawLine(D2D1::Point2F(box.left + 6.8f, box.top + 11.5f), D2D1::Point2F(box.right - 3.5f, box.top + 4.5f), br, 1.8f);
            } else {
                br->SetColor(D2D1::ColorF(0.04f, 0.05f, 0.07f, 0.96f));
                rt->FillRoundedRectangle(D2D1::RoundedRect(box, 4.0f, 4.0f), br);
                br->SetColor(hov ? to_d2d(colors.accent, 0.8f) : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.24f));
                rt->DrawRoundedRectangle(D2D1::RoundedRect(box, 4.0f, 4.0f), br, 1.2f);
            }
            br->SetColor(to_d2d(hov ? colors.foreground : colors.tab_inactive_fg));
            const wchar_t* lbl = L"Remember encrypted in Windows Credential Manager";
            rt->DrawTextW(lbl, static_cast<UINT32>(std::wcslen(lbl)), gfx.fmt_small.get(),
                          D2D1::RectF(box.right + 10.0f, cy, w - pad, cy + 24.0f), br);
        } else {
            chk_row_rc = {};
        }

        // Footer bar + buttons
        const float footer_y = h - 54.0f;
        br->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.06f));
        rt->FillRectangle(D2D1::RectF(0.0f, footer_y, w, footer_y + 1.0f), br);

        const float by0 = footer_y + 11.0f;
        const float by1 = by0 + 32.0f;
        btn_ok = D2D1::RectF(w - pad - 96.0f, by0, w - pad, by1);
        btn_cancel = D2D1::RectF(btn_ok.left - 96.0f, by0, btn_ok.left - 10.0f, by1);

        draw_modern_button(rt, br, gfx.fmt_btn.get(), btn_cancel, L"Cancel",
                           ButtonTone::Secondary, pt_in_rect(hover_x, hover_y, btn_cancel), false, colors);
        draw_modern_button(rt, br, gfx.fmt_btn.get(), btn_ok, L"OK",
                           ButtonTone::Primary, pt_in_rect(hover_x, hover_y, btn_ok), true, colors);

        if (rt->EndDraw() == D2DERR_RECREATE_TARGET) {
            gfx.discard_rt();
        }
    }
};

LRESULT CALLBACK secret_dlg_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = reinterpret_cast<SecretDlgState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_CREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
        st = static_cast<SecretDlgState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        SetTimer(hwnd, kCaretTimerId, 530, nullptr);
        return 0;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wp, lp);

    switch (msg) {
    case WM_ERASEBKGND:
        return 1;
    case WM_SIZE:
        st->gfx.resize(hwnd);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_TIMER:
        if (wp == kCaretTimerId) {
            st->caret_on = !st->caret_on;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        BeginPaint(hwnd, &ps);
        st->render(hwnd);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_MOUSEMOVE: {
        const float scale = static_cast<float>(window_dpi(hwnd)) / 96.0f;
        st->hover_x = static_cast<float>(GET_X_LPARAM(lp)) / scale;
        st->hover_y = static_cast<float>(GET_Y_LPARAM(lp)) / scale;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            const bool over_hand =
                pt_in_rect(st->hover_x, st->hover_y, st->btn_ok) ||
                pt_in_rect(st->hover_x, st->hover_y, st->btn_cancel) ||
                (st->allow_remember && pt_in_rect(st->hover_x, st->hover_y, st->chk_row_rc));
            const bool over_input = pt_in_rect(st->hover_x, st->hover_y, st->input_rc);
            SetCursor(LoadCursorW(nullptr, over_hand ? IDC_HAND : (over_input ? IDC_IBEAM : IDC_ARROW)));
            return TRUE;
        }
        break;
    case WM_LBUTTONUP: {
        const float scale = static_cast<float>(window_dpi(hwnd)) / 96.0f;
        const float x = static_cast<float>(GET_X_LPARAM(lp)) / scale;
        const float y = static_cast<float>(GET_Y_LPARAM(lp)) / scale;
        if (pt_in_rect(x, y, st->btn_ok)) {
            st->accepted = true;
            st->running = false;
        } else if (pt_in_rect(x, y, st->btn_cancel)) {
            st->secret.wipe();
            st->accepted = false;
            st->running = false;
        } else if (st->allow_remember && pt_in_rect(x, y, st->chk_row_rc)) {
            st->remember = !st->remember;
            InvalidateRect(hwnd, nullptr, FALSE);
        } else if (pt_in_rect(x, y, st->input_rc)) {
            st->select_all = false;
            st->caret_on = true;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_KEYDOWN: {
        const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        if (wp == VK_ESCAPE) {
            st->secret.wipe();
            st->accepted = false;
            st->running = false;
            return 0;
        }
        if (wp == VK_RETURN) {
            st->accepted = true;
            st->running = false;
            return 0;
        }
        if (wp == VK_BACK) {
            if (st->select_all) {
                st->secret.wipe();
                st->select_all = false;
            } else {
                st->secret.pop_back_utf8();
            }
            st->caret_on = true;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        if (ctrl && wp == 'A') {
            if (!st->secret.empty()) {
                st->select_all = true;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        if (ctrl && wp == 'V') {
            std::string clip = read_clipboard_utf8(hwnd);
            clip.erase(std::remove_if(clip.begin(), clip.end(), [](char c) {
                return c == '\r' || c == '\n';
            }), clip.end());
            if (!clip.empty()) {
                if (st->select_all) {
                    st->secret.wipe();
                    st->select_all = false;
                }
                st->secret.append(clip);
                crypto::secure_wipe(clip.data(), clip.capacity());
                st->caret_on = true;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        return 0;
    }
    case WM_CHAR: {
        const wchar_t ch = static_cast<wchar_t>(wp);
        if (ch < 0x20 || ch == 0x7F) return 0;
        if (st->select_all) {
            st->secret.wipe();
            st->select_all = false;
        }
        std::string u8;
        append_utf8(u8, static_cast<uint32_t>(ch));
        st->secret.append(u8);
        crypto::secure_wipe(u8.data(), u8.capacity());
        st->caret_on = true;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_DESTROY:
        KillTimer(hwnd, kCaretTimerId);
        return 0;
    case WM_CLOSE:
        st->secret.wipe();
        st->accepted = false;
        st->running = false;
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void ensure_dialog_classes_registered() {
    static bool registered = false;
    if (registered) return;
    HINSTANCE hinst = GetModuleHandleW(nullptr);
    HICON icon = LoadIconW(hinst, MAKEINTRESOURCEW(IDI_ZEROTERM));

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.hInstance = hinst;
    wc.hIcon = icon;
    wc.hIconSm = icon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;

    wc.lpfnWndProc = host_key_dlg_proc;
    wc.lpszClassName = L"ZeroTermHostKeyDlg";
    RegisterClassExW(&wc);

    wc.lpfnWndProc = secret_dlg_proc;
    wc.lpszClassName = L"ZeroTermSecretDlg";
    RegisterClassExW(&wc);
    registered = true;
}

} // namespace

std::optional<SecureString> show_secret_prompt(
    HWND owner,
    std::string_view title,
    std::string_view message,
    bool allow_remember,
    bool& remember_out,
    const ColorPalette& colors) {
    ensure_dialog_classes_registered();
    HINSTANCE hinst = GetModuleHandleW(nullptr);
    remember_out = false;

    SecretDlgState st;
    st.message = utf8_to_wide(message);
    st.allow_remember = allow_remember;
    st.colors = colors;

    constexpr int kDipW = 450;
    const int kDipH = allow_remember ? 212 : 178;

    HWND dlg = CreateWindowExW(
        0,
        L"ZeroTermSecretDlg",
        utf8_to_wide(title).c_str(),
        WS_POPUP | WS_CAPTION | WS_SYSMENU,
        0, 0, kDipW, kDipH, owner, nullptr, hinst, &st);
    if (!dlg) return std::nullopt;

    apply_dark_window_chrome(dlg, colors);
    size_and_center_over_owner(dlg, owner, kDipW, kDipH);
    if (!st.gfx.init(dlg)) {
        DestroyWindow(dlg);
        return std::nullopt;
    }

    run_modal_loop(dlg, owner, st.running);

    if (!st.accepted) {
        st.secret.wipe();
        return std::nullopt;
    }
    remember_out = st.remember;
    return std::move(st.secret);
}

bool show_host_key_dialog(
    HWND owner,
    const HostKeyInfo& info,
    const ColorPalette& colors) {
    ensure_dialog_classes_registered();
    HINSTANCE hinst = GetModuleHandleW(nullptr);

    HostKeyDlgState st;
    st.info = &info;
    st.colors = colors;
    st.focus_trust = false; // Safe default: Cancel

    const bool is_changed = (info.status == HostKeyStatus::Changed);
    const wchar_t* title = is_changed
        ? L"Host Key Changed — Security Warning"
        : L"Verify SSH Host Key";

    constexpr int kDipW = 500;
    const int kDipH = is_changed ? 292 : 272;

    HWND dlg = CreateWindowExW(
        0,
        L"ZeroTermHostKeyDlg",
        title,
        WS_POPUP | WS_CAPTION | WS_SYSMENU,
        0, 0, kDipW, kDipH, owner, nullptr, hinst, &st);
    if (!dlg) return false;

    apply_dark_window_chrome(dlg, colors);
    size_and_center_over_owner(dlg, owner, kDipW, kDipH);
    if (!st.gfx.init(dlg)) {
        DestroyWindow(dlg);
        return false;
    }

    run_modal_loop(dlg, owner, st.running);
    return st.trusted;
}

} // namespace zt::ui
