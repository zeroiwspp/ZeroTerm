#include "ui/renderer.hpp"
#include "core/secure_string.hpp"

#include <d2d1effects.h>
#include <roapi.h>
#include <wincodec.h>
#include <windows.foundation.h>
#include <windows.graphics.effects.h>
#include <windows.graphics.effects.interop.h>
#include <windows.ui.composition.desktop.h>
#include <windows.ui.composition.h>
#include <windows.ui.composition.interop.h>
#include <winstring.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstring>
#include <cwchar>
#include <string>

namespace zt::ui {

namespace {

namespace WUC = ABI::Windows::UI::Composition;
namespace WUCD = ABI::Windows::UI::Composition::Desktop;
namespace WGE = ABI::Windows::Graphics::Effects;
namespace WF = ABI::Windows::Foundation;

template <typename T>
void safe_release(T*& p) noexcept {
    if (p) {
        p->Release();
        p = nullptr;
    }
}

// Zero-dependency COM implementation of D2D1 GaussianBlur IGraphicsEffect + IGraphicsEffectD2D1Interop
// for real-time hardware-accelerated blur behind the window via Windows.UI.Composition BackdropBrush.
class HostGaussianBlurEffect final : public WGE::IGraphicsEffect,
                                     public WGE::IGraphicsEffectD2D1Interop {
public:
    HostGaussianBlurEffect(float blur_amount, WGE::IGraphicsEffectSource* source) noexcept
        : blur_amount_(blur_amount), source_(source) {
        if (source_) source_->AddRef();
        (void)WindowsCreateString(L"ZTBlur", 6, &name_);
    }

    ~HostGaussianBlurEffect() {
        safe_release(source_);
        if (name_) {
            WindowsDeleteString(name_);
            name_ = nullptr;
        }
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IInspectable) ||
            riid == __uuidof(WGE::IGraphicsEffect) || riid == __uuidof(WGE::IGraphicsEffectSource)) {
            *ppv = static_cast<WGE::IGraphicsEffect*>(this);
            AddRef();
            return S_OK;
        }
        if (riid == __uuidof(WGE::IGraphicsEffectD2D1Interop)) {
            *ppv = static_cast<WGE::IGraphicsEffectD2D1Interop*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return ref_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        const ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* count, IID** iids) override {
        if (count) *count = 0;
        if (iids) *iids = nullptr;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* name) override {
        return WindowsCreateString(L"ZeroTerm.HostGaussianBlurEffect", 31, name);
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* tl) override {
        if (tl) *tl = BaseTrust;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Name(HSTRING* name) override {
        return WindowsDuplicateString(name_, name);
    }

    HRESULT STDMETHODCALLTYPE put_Name(HSTRING name) override {
        if (name_) {
            WindowsDeleteString(name_);
            name_ = nullptr;
        }
        return WindowsDuplicateString(name, &name_);
    }

    HRESULT STDMETHODCALLTYPE GetEffectId(GUID* id) override {
        if (!id) return E_POINTER;
        *id = CLSID_D2D1GaussianBlur;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetNamedPropertyMapping(
        LPCWSTR name, UINT* index, WGE::GRAPHICS_EFFECT_PROPERTY_MAPPING* mapping) override {
        if (!name || !index || !mapping) return E_POINTER;
        if (std::wcscmp(name, L"BlurAmount") == 0) {
            *index = D2D1_GAUSSIANBLUR_PROP_STANDARD_DEVIATION;
            *mapping = WGE::GRAPHICS_EFFECT_PROPERTY_MAPPING_DIRECT;
            return S_OK;
        }
        return E_INVALIDARG;
    }

    HRESULT STDMETHODCALLTYPE GetPropertyCount(UINT* count) override {
        if (!count) return E_POINTER;
        *count = 3;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetProperty(UINT index, WF::IPropertyValue** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;

        HSTRING cls = nullptr;
        const wchar_t* pv_cls = RuntimeClass_Windows_Foundation_PropertyValue;
        HRESULT hr = WindowsCreateString(pv_cls, static_cast<UINT32>(std::wcslen(pv_cls)), &cls);
        if (FAILED(hr)) return hr;

        WF::IPropertyValueStatics* statics = nullptr;
        hr = RoGetActivationFactory(cls, __uuidof(WF::IPropertyValueStatics), reinterpret_cast<void**>(&statics));
        WindowsDeleteString(cls);
        if (FAILED(hr) || !statics) return hr;

        IInspectable* insp = nullptr;
        if (index == D2D1_GAUSSIANBLUR_PROP_STANDARD_DEVIATION) {
            hr = statics->CreateSingle(blur_amount_, &insp);
        } else if (index == D2D1_GAUSSIANBLUR_PROP_OPTIMIZATION) {
            hr = statics->CreateUInt32(D2D1_GAUSSIANBLUR_OPTIMIZATION_BALANCED, &insp);
        } else if (index == D2D1_GAUSSIANBLUR_PROP_BORDER_MODE) {
            hr = statics->CreateUInt32(D2D1_BORDER_MODE_HARD, &insp);
        } else {
            hr = E_INVALIDARG;
        }
        statics->Release();

        if (SUCCEEDED(hr) && insp) {
            hr = insp->QueryInterface(__uuidof(WF::IPropertyValue), reinterpret_cast<void**>(value));
            insp->Release();
        }
        return hr;
    }

    HRESULT STDMETHODCALLTYPE GetSource(UINT index, WGE::IGraphicsEffectSource** source) override {
        if (!source || index != 0 || !source_) return E_INVALIDARG;
        source_->AddRef();
        *source = source_;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetSourceCount(UINT* count) override {
        if (!count) return E_POINTER;
        *count = 1;
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_{1};
    float blur_amount_ = 16.0f;
    WGE::IGraphicsEffectSource* source_ = nullptr;
    HSTRING name_ = nullptr;
};

void append_utf16(std::wstring& dst, uint32_t cp) {
    if (cp < 0x20 || cp == 0x7F) {
        dst.push_back(L' ');
    } else if (cp <= 0xFFFF) {
        dst.push_back(static_cast<wchar_t>(cp));
    } else if (cp <= 0x10FFFF) {
        const uint32_t v = cp - 0x10000;
        dst.push_back(static_cast<wchar_t>(0xD800 + (v >> 10)));
        dst.push_back(static_cast<wchar_t>(0xDC00 + (v & 0x3FF)));
    } else {
        dst.push_back(0xFFFD);
    }
}

constexpr float kTabMinWidth = 72.0f;
constexpr float kTabMaxWidth = 220.0f;
constexpr float kNewBtnWidth = 32.0f;
constexpr float kSftpBtnWidth = 60.0f;
constexpr float kReconnectBtnWidth = 34.0f;
constexpr float kSettingsBtnWidth = 38.0f;
constexpr float kWinBtnWidth = 46.0f;
constexpr float kRightDividerGap = 8.0f;
constexpr float kMinDragSpace = 48.0f;
constexpr float kTabStartX = 4.0f;
constexpr float kTabGap = 2.0f;

float right_cluster_width(TopBarActions a) noexcept {
    float w = kSettingsBtnWidth + kRightDividerGap + kWinBtnWidth * 3.0f;
    if (a.show_reconnect) w += kReconnectBtnWidth + 2.0f;
    if (a.show_sftp) w += kSftpBtnWidth + 4.0f;
    return w;
}

float compute_tab_width(float total_dip_w, size_t tab_count, TopBarActions a) noexcept {
    if (tab_count == 0) return kTabMaxWidth;
    const float reserved = kTabStartX + kNewBtnWidth + 6.0f + kMinDragSpace + right_cluster_width(a);
    const float avail = std::max(60.0f, total_dip_w - reserved);
    const float per = (avail - static_cast<float>(tab_count - 1) * kTabGap) / static_cast<float>(tab_count);
    return std::clamp(per, kTabMinWidth, kTabMaxWidth);
}

} // namespace

struct Renderer::WinCompState {
    WUC::ICompositor* compositor = nullptr;
    WUC::ICompositor2* compositor2 = nullptr;
    WUC::ICompositorInterop* comp_interop = nullptr;
    WUCD::ICompositorDesktopInterop* desktop_interop = nullptr;
    WUCD::IDesktopWindowTarget* desktop_target = nullptr;
    WUC::ICompositionTarget* comp_target = nullptr;
    WUC::IContainerVisual* root_container = nullptr;
    WUC::IVisual* root_visual = nullptr;
    WUC::IVisualCollection* children = nullptr;
    WUC::ISpriteVisual* blur_sprite = nullptr;
    WUC::IVisual* blur_visual = nullptr;
    WUC::ICompositionBackdropBrush* backdrop = nullptr;
    WUC::ICompositionBrush* backdrop_brush = nullptr;
    WUC::ICompositionSurface* swap_surface = nullptr;
    WUC::ICompositionSurfaceBrush* swap_brush = nullptr;
    WUC::ISpriteVisual* content_sprite = nullptr;
    WUC::IVisual* content_visual = nullptr;

    ~WinCompState() { reset(); }

    void reset() noexcept {
        if (comp_target) (void)comp_target->put_Root(nullptr);
        safe_release(content_visual);
        safe_release(content_sprite);
        safe_release(swap_brush);
        safe_release(swap_surface);
        safe_release(backdrop_brush);
        safe_release(backdrop);
        safe_release(blur_visual);
        safe_release(blur_sprite);
        safe_release(children);
        safe_release(root_visual);
        safe_release(root_container);
        safe_release(comp_target);
        safe_release(desktop_target);
        safe_release(desktop_interop);
        safe_release(comp_interop);
        safe_release(compositor2);
        safe_release(compositor);
    }

    bool init(HWND hwnd, IDXGISwapChain1* swap_chain) noexcept {
        reset();
        if (!hwnd || !swap_chain) return false;

        HSTRING hcomp = nullptr;
        const wchar_t* comp_cls = RuntimeClass_Windows_UI_Composition_Compositor;
        if (FAILED(WindowsCreateString(comp_cls, static_cast<UINT32>(std::wcslen(comp_cls)), &hcomp))) {
            return false;
        }
        IInspectable* insp = nullptr;
        const HRESULT hr_act = RoActivateInstance(hcomp, &insp);
        WindowsDeleteString(hcomp);
        if (FAILED(hr_act) || !insp) {
            return false;
        }

        const bool qi_ok =
            SUCCEEDED(insp->QueryInterface(__uuidof(WUC::ICompositor), reinterpret_cast<void**>(&compositor))) &&
            SUCCEEDED(insp->QueryInterface(__uuidof(WUC::ICompositor2), reinterpret_cast<void**>(&compositor2))) &&
            SUCCEEDED(insp->QueryInterface(__uuidof(WUC::ICompositorInterop), reinterpret_cast<void**>(&comp_interop))) &&
            SUCCEEDED(insp->QueryInterface(__uuidof(WUCD::ICompositorDesktopInterop), reinterpret_cast<void**>(&desktop_interop)));
        insp->Release();
        if (!qi_ok || !compositor || !compositor2 || !comp_interop || !desktop_interop) {
            reset();
            return false;
        }

        if (FAILED(desktop_interop->CreateDesktopWindowTarget(hwnd, TRUE, &desktop_target)) || !desktop_target ||
            FAILED(desktop_target->QueryInterface(__uuidof(WUC::ICompositionTarget), reinterpret_cast<void**>(&comp_target))) || !comp_target) {
            reset();
            return false;
        }

        auto set_full_relative = [](WUC::IVisual* vis) {
            if (!vis) return;
            WUC::IVisual2* v2 = nullptr;
            if (SUCCEEDED(vis->QueryInterface(__uuidof(WUC::IVisual2), reinterpret_cast<void**>(&v2))) && v2) {
                (void)v2->put_RelativeSizeAdjustment({1.0f, 1.0f});
                v2->Release();
            }
        };

        if (FAILED(compositor->CreateContainerVisual(&root_container)) || !root_container ||
            FAILED(root_container->QueryInterface(__uuidof(WUC::IVisual), reinterpret_cast<void**>(&root_visual))) || !root_visual ||
            FAILED(root_container->get_Children(&children)) || !children) {
            reset();
            return false;
        }
        set_full_relative(root_visual);
        if (FAILED(comp_target->put_Root(root_visual))) {
            reset();
            return false;
        }

        // Bottom child: unblurred BackdropBrush + configurable D2D1 Gaussian blur visual
        // (CreateBackdropBrush samples live raw pixels behind our visual without Win11's ~30px
        // HostBackdropBrush pre-blur, giving true continuous 0..60 px Gaussian blur.)
        if (FAILED(compositor->CreateSpriteVisual(&blur_sprite)) || !blur_sprite ||
            FAILED(blur_sprite->QueryInterface(__uuidof(WUC::IVisual), reinterpret_cast<void**>(&blur_visual))) || !blur_visual) {
            reset();
            return false;
        }
        set_full_relative(blur_visual);
        (void)blur_visual->put_IsVisible(FALSE);
        if (SUCCEEDED(compositor2->CreateBackdropBrush(&backdrop)) && backdrop) {
            (void)backdrop->QueryInterface(__uuidof(WUC::ICompositionBrush), reinterpret_cast<void**>(&backdrop_brush));
        }
        (void)children->InsertAtBottom(blur_visual);

        // Top child: Direct2D premultiplied-alpha DXGI swapchain surface
        if (FAILED(comp_interop->CreateCompositionSurfaceForSwapChain(swap_chain, &swap_surface)) || !swap_surface ||
            FAILED(compositor->CreateSurfaceBrushWithSurface(swap_surface, &swap_brush)) || !swap_brush) {
            reset();
            return false;
        }
        (void)swap_brush->put_Stretch(WUC::CompositionStretch_Fill);

        WUC::ICompositionBrush* swap_cbrush = nullptr;
        if (FAILED(swap_brush->QueryInterface(__uuidof(WUC::ICompositionBrush), reinterpret_cast<void**>(&swap_cbrush))) || !swap_cbrush) {
            reset();
            return false;
        }

        const bool content_ok =
            SUCCEEDED(compositor->CreateSpriteVisual(&content_sprite)) && content_sprite &&
            SUCCEEDED(content_sprite->put_Brush(swap_cbrush)) &&
            SUCCEEDED(content_sprite->QueryInterface(__uuidof(WUC::IVisual), reinterpret_cast<void**>(&content_visual))) && content_visual;
        swap_cbrush->Release();
        if (!content_ok) {
            reset();
            return false;
        }
        set_full_relative(content_visual);
        (void)children->InsertAtTop(content_visual);
        return true;
    }

    void set_blur(bool enabled, float radius) noexcept {
        if (!blur_visual || !blur_sprite) return;
        if (!enabled || !backdrop_brush || !compositor) {
            (void)blur_visual->put_IsVisible(FALSE);
            return;
        }

        const float sigma = std::clamp(radius, 0.0f, 60.0f);
        if (sigma < 0.1f) {
            (void)blur_visual->put_IsVisible(FALSE);
            return;
        }

        HSTRING hsrc_cls = nullptr;
        HSTRING hsrc_name = nullptr;
        const wchar_t* src_cls = RuntimeClass_Windows_UI_Composition_CompositionEffectSourceParameter;
        if (FAILED(WindowsCreateString(src_cls, static_cast<UINT32>(std::wcslen(src_cls)), &hsrc_cls)) ||
            FAILED(WindowsCreateString(L"Source", 6, &hsrc_name))) {
            if (hsrc_cls) WindowsDeleteString(hsrc_cls);
            if (hsrc_name) WindowsDeleteString(hsrc_name);
            return;
        }

        WUC::ICompositionEffectSourceParameterFactory* src_fac = nullptr;
        WUC::ICompositionEffectSourceParameter* src_param = nullptr;
        WGE::IGraphicsEffectSource* eff_src = nullptr;

        if (SUCCEEDED(RoGetActivationFactory(hsrc_cls, __uuidof(WUC::ICompositionEffectSourceParameterFactory),
                                             reinterpret_cast<void**>(&src_fac))) && src_fac &&
            SUCCEEDED(src_fac->Create(hsrc_name, &src_param)) && src_param &&
            SUCCEEDED(src_param->QueryInterface(__uuidof(WGE::IGraphicsEffectSource),
                                                reinterpret_cast<void**>(&eff_src))) && eff_src) {
            auto* blur_eff = new HostGaussianBlurEffect(sigma, eff_src);
            WUC::ICompositionEffectFactory* eff_fac = nullptr;
            if (SUCCEEDED(compositor->CreateEffectFactory(blur_eff, &eff_fac)) && eff_fac) {
                WUC::ICompositionEffectBrush* eff_brush = nullptr;
                if (SUCCEEDED(eff_fac->CreateBrush(&eff_brush)) && eff_brush) {
                    (void)eff_brush->SetSourceParameter(hsrc_name, backdrop_brush);
                    WUC::ICompositionBrush* cb = nullptr;
                    if (SUCCEEDED(eff_brush->QueryInterface(__uuidof(WUC::ICompositionBrush),
                                                            reinterpret_cast<void**>(&cb))) && cb) {
                        (void)blur_sprite->put_Brush(cb);
                        (void)blur_visual->put_IsVisible(TRUE);
                        cb->Release();
                    }
                    eff_brush->Release();
                }
                eff_fac->Release();
            }
            blur_eff->Release();
        }

        safe_release(eff_src);
        safe_release(src_param);
        safe_release(src_fac);
        WindowsDeleteString(hsrc_name);
        WindowsDeleteString(hsrc_cls);
    }
};

Renderer::Renderer() = default;

Renderer::~Renderer() {
    shutdown();
}

bool Renderer::initialize(HWND hwnd, const AppConfig& config) {
    hwnd_ = hwnd;
    dpi_ = static_cast<float>(GetDpiForWindow(hwnd));
    if (dpi_ < 72.0f) dpi_ = 96.0f;

    RECT rc{};
    GetClientRect(hwnd, &rc);
    pixel_w_ = static_cast<uint32_t>(std::max<LONG>(1, rc.right - rc.left));
    pixel_h_ = static_cast<uint32_t>(std::max<LONG>(1, rc.bottom - rc.top));

    D2D1_FACTORY_OPTIONS factory_opts{};
    if (FAILED(D2D1CreateFactory(
            D2D1_FACTORY_TYPE_SINGLE_THREADED,
            __uuidof(ID2D1Factory1),
            &factory_opts,
            reinterpret_cast<void**>(&d2d_factory_)))) {
        return false;
    }
    if (FAILED(DWriteCreateFactory(
            DWRITE_FACTORY_TYPE_SHARED,
            __uuidof(IDWriteFactory),
            reinterpret_cast<IUnknown**>(&dwrite_factory_)))) {
        return false;
    }
    if (!rebuild_fonts(config)) {
        return false;
    }
    if (!ensure_device_resources()) {
        return false;
    }
    update_backdrop(config);
    update_background(config);
    return true;
}

void Renderer::shutdown() noexcept {
    discard_device_resources();
    bg_src_bgra_.clear();
    bg_src_w_ = 0;
    bg_src_h_ = 0;
    bg_cached_path_.clear();
    safe_release(font_regular_);
    safe_release(font_bold_);
    safe_release(font_italic_);
    safe_release(font_bold_italic_);
    safe_release(font_ui_);
    safe_release(font_ui_bold_);
    safe_release(font_ui_sub_);
    safe_release(font_ui_heading_);
    safe_release(font_ui_mono_);
    safe_release(dwrite_factory_);
    safe_release(d2d_factory_);
}

void Renderer::discard_device_resources() noexcept {
    safe_release(bg_bitmap_);
    safe_release(brush_);
    if (target_) {
        target_->SetTarget(nullptr);
    }
    safe_release(backbuffer_bitmap_);
    if (win_comp_) {
        win_comp_->reset();
        win_comp_.reset();
    }
    safe_release(dcomp_visual_);
    safe_release(dcomp_target_);
    safe_release(dcomp_device_);
    safe_release(swap_chain_);
    safe_release(target_);
    safe_release(d2d_device_);
    safe_release(dxgi_device_);
    safe_release(d3d_device_);
}

bool Renderer::bind_swap_chain_bitmap() {
    if (!swap_chain_ || !target_) return false;
    target_->SetTarget(nullptr);
    safe_release(backbuffer_bitmap_);

    IDXGISurface* surface = nullptr;
    if (FAILED(swap_chain_->GetBuffer(0, __uuidof(IDXGISurface), reinterpret_cast<void**>(&surface))) || !surface) {
        return false;
    }
    const D2D1_BITMAP_PROPERTIES1 bp = D2D1::BitmapProperties1(
        D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
        D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED),
        dpi_, dpi_);
    const HRESULT hr = target_->CreateBitmapFromDxgiSurface(surface, &bp, &backbuffer_bitmap_);
    surface->Release();
    if (FAILED(hr) || !backbuffer_bitmap_) {
        return false;
    }
    target_->SetTarget(backbuffer_bitmap_);
    target_->SetDpi(dpi_, dpi_);
    target_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
    return true;
}

bool Renderer::ensure_device_resources() {
    if (target_ && swap_chain_ && backbuffer_bitmap_) return true;
    if (!d2d_factory_ || !hwnd_) return false;

    discard_device_resources();

    // 1. Direct3D 11 device (BGRA support required for Direct2D 1.1; hardware first, WARP fallback)
    const UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT;
    static constexpr D3D_FEATURE_LEVEL kLevels[] = {
        D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0,
        D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0,
        D3D_FEATURE_LEVEL_9_3,  D3D_FEATURE_LEVEL_9_1,
    };
    HRESULT hr = D3D11CreateDevice(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags,
        kLevels, static_cast<UINT>(std::size(kLevels)), D3D11_SDK_VERSION,
        &d3d_device_, nullptr, nullptr);
    if (FAILED(hr)) {
        hr = D3D11CreateDevice(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, flags,
            kLevels, static_cast<UINT>(std::size(kLevels)), D3D11_SDK_VERSION,
            &d3d_device_, nullptr, nullptr);
    }
    if (FAILED(hr) || !d3d_device_) {
        discard_device_resources();
        return false;
    }

    if (FAILED(d3d_device_->QueryInterface(__uuidof(IDXGIDevice), reinterpret_cast<void**>(&dxgi_device_))) ||
        !dxgi_device_) {
        discard_device_resources();
        return false;
    }

    // 2. Direct2D 1.1 device & context
    if (FAILED(d2d_factory_->CreateDevice(dxgi_device_, &d2d_device_)) || !d2d_device_) {
        discard_device_resources();
        return false;
    }
    if (FAILED(d2d_device_->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &target_)) || !target_) {
        discard_device_resources();
        return false;
    }

    // 3. DXGI 1.2 Composition SwapChain with true premultiplied alpha so desktop pixels and our
    //    GPU Gaussian blur layer composite cleanly behind Direct2D while text stays 100% opaque and sharp!
    IDXGIAdapter* adapter = nullptr;
    IDXGIFactory2* dxgi_factory = nullptr;
    if (FAILED(dxgi_device_->GetAdapter(&adapter)) || !adapter ||
        FAILED(adapter->GetParent(__uuidof(IDXGIFactory2), reinterpret_cast<void**>(&dxgi_factory))) || !dxgi_factory) {
        safe_release(adapter);
        safe_release(dxgi_factory);
        discard_device_resources();
        return false;
    }
    adapter->Release();

    DXGI_SWAP_CHAIN_DESC1 scd{};
    scd.Width = std::max<uint32_t>(1, pixel_w_);
    scd.Height = std::max<uint32_t>(1, pixel_h_);
    scd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    scd.Stereo = FALSE;
    scd.SampleDesc.Count = 1;
    scd.SampleDesc.Quality = 0;
    scd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    scd.BufferCount = 2;
    scd.Scaling = DXGI_SCALING_STRETCH;
    scd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    scd.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;

    hr = dxgi_factory->CreateSwapChainForComposition(dxgi_device_, &scd, nullptr, &swap_chain_);
    dxgi_factory->Release();
    if (FAILED(hr) || !swap_chain_) {
        discard_device_resources();
        return false;
    }

    // 4. Bind swap chain into a Windows.UI.Composition visual tree (bottom: GPU Gaussian blur
    //    over HostBackdropBrush; top: our premultiplied Direct2D swapchain). Falls back cleanly
    //    to classic DirectComposition if WinRT composition is unavailable.
    auto wc = std::make_unique<WinCompState>();
    if (wc->init(hwnd_, swap_chain_)) {
        win_comp_ = std::move(wc);
        apply_backdrop_visual();
    } else if (FAILED(DCompositionCreateDevice(dxgi_device_, __uuidof(IDCompositionDevice), reinterpret_cast<void**>(&dcomp_device_))) ||
               !dcomp_device_ ||
               FAILED(dcomp_device_->CreateTargetForHwnd(hwnd_, TRUE, &dcomp_target_)) || !dcomp_target_ ||
               FAILED(dcomp_device_->CreateVisual(&dcomp_visual_)) || !dcomp_visual_ ||
               FAILED(dcomp_visual_->SetContent(swap_chain_)) ||
               FAILED(dcomp_target_->SetRoot(dcomp_visual_)) ||
               FAILED(dcomp_device_->Commit())) {
        discard_device_resources();
        return false;
    }

    if (!bind_swap_chain_bitmap()) {
        discard_device_resources();
        return false;
    }

    if (FAILED(target_->CreateSolidColorBrush(D2D1::ColorF(D2D1::ColorF::White), &brush_))) {
        discard_device_resources();
        return false;
    }
    if (!bg_src_bgra_.empty() && bg_src_w_ > 0 && bg_src_h_ > 0) {
        rebuild_bg_gpu_bitmap();
    }
    return true;
}

bool Renderer::load_bg_source_wic(const std::string& path_utf8) {
    bg_src_bgra_.clear();
    bg_src_w_ = 0;
    bg_src_h_ = 0;
    if (path_utf8.empty()) return false;

    IWICImagingFactory* wic = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&wic))) || !wic) {
        return false;
    }

    IWICBitmapDecoder* decoder = nullptr;
    IWICBitmapFrameDecode* frame = nullptr;
    IWICFormatConverter* conv = nullptr;
    IWICBitmapScaler* scaler = nullptr;
    bool ok = false;

    const std::wstring wpath = utf8_to_wide(path_utf8);
    if (SUCCEEDED(wic->CreateDecoderFromFilename(wpath.c_str(), nullptr, GENERIC_READ, WICDecodeMetadataCacheOnLoad, &decoder)) &&
        decoder &&
        SUCCEEDED(decoder->GetFrame(0, &frame)) && frame) {
        UINT orig_w = 0, orig_h = 0;
        if (SUCCEEDED(frame->GetSize(&orig_w, &orig_h)) && orig_w > 0 && orig_h > 0) {
            IWICBitmapSource* source = frame;
            UINT dst_w = orig_w;
            UINT dst_h = orig_h;
            constexpr UINT kMaxW = 1920;
            constexpr UINT kMaxH = 1200;
            if (orig_w > kMaxW || orig_h > kMaxH) {
                const double sx = static_cast<double>(kMaxW) / static_cast<double>(orig_w);
                const double sy = static_cast<double>(kMaxH) / static_cast<double>(orig_h);
                const double s = std::min(sx, sy);
                dst_w = std::max<UINT>(1, static_cast<UINT>(orig_w * s));
                dst_h = std::max<UINT>(1, static_cast<UINT>(orig_h * s));
                if (SUCCEEDED(wic->CreateBitmapScaler(&scaler)) && scaler &&
                    SUCCEEDED(scaler->Initialize(frame, dst_w, dst_h, WICBitmapInterpolationModeFant))) {
                    source = scaler;
                }
            }

            if (SUCCEEDED(wic->CreateFormatConverter(&conv)) && conv &&
                SUCCEEDED(conv->Initialize(source, GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom))) {
                const UINT stride = dst_w * 4;
                std::vector<uint8_t> pixels(static_cast<size_t>(stride) * static_cast<size_t>(dst_h));
                if (SUCCEEDED(conv->CopyPixels(nullptr, stride, static_cast<UINT>(pixels.size()), pixels.data()))) {
                    bg_src_w_ = dst_w;
                    bg_src_h_ = dst_h;
                    bg_src_bgra_ = std::move(pixels);
                    ok = true;
                }
            }
        }
    }

    safe_release(conv);
    safe_release(scaler);
    safe_release(frame);
    safe_release(decoder);
    safe_release(wic);
    return ok;
}

void Renderer::rebuild_bg_gpu_bitmap() {
    safe_release(bg_bitmap_);
    if (!target_ || bg_src_bgra_.empty() || bg_src_w_ == 0 || bg_src_h_ == 0) return;

    const int w = static_cast<int>(bg_src_w_);
    const int h = static_cast<int>(bg_src_h_);
    std::vector<uint8_t> cur = bg_src_bgra_;

    // Fast O(W*H) 3-pass separable box blur (converges cleanly to true Gaussian blur)
    const int radius = std::clamp(static_cast<int>(std::lround(bg_cached_blur_ * 0.6f)), 0, 28);
    if (radius > 0) {
        std::vector<uint8_t> tmp(cur.size());
        const int denom = 2 * radius + 1;

        for (int pass = 0; pass < 3; ++pass) {
            // Horizontal pass: cur -> tmp
            for (int y = 0; y < h; ++y) {
                const uint8_t* row_in = cur.data() + static_cast<size_t>(y) * static_cast<size_t>(w) * 4;
                uint8_t* row_out = tmp.data() + static_cast<size_t>(y) * static_cast<size_t>(w) * 4;
                int sum[4] = {0, 0, 0, 0};
                for (int k = -radius; k <= radius; ++k) {
                    const int cx = std::clamp(k, 0, w - 1);
                    const uint8_t* px = row_in + static_cast<size_t>(cx) * 4;
                    sum[0] += px[0]; sum[1] += px[1]; sum[2] += px[2]; sum[3] += px[3];
                }
                for (int x = 0; x < w; ++x) {
                    uint8_t* dst = row_out + static_cast<size_t>(x) * 4;
                    dst[0] = static_cast<uint8_t>(sum[0] / denom);
                    dst[1] = static_cast<uint8_t>(sum[1] / denom);
                    dst[2] = static_cast<uint8_t>(sum[2] / denom);
                    dst[3] = static_cast<uint8_t>(sum[3] / denom);

                    const int x_add = std::min(x + radius + 1, w - 1);
                    const int x_sub = std::max(x - radius, 0);
                    const uint8_t* pa = row_in + static_cast<size_t>(x_add) * 4;
                    const uint8_t* ps = row_in + static_cast<size_t>(x_sub) * 4;
                    sum[0] += pa[0] - ps[0];
                    sum[1] += pa[1] - ps[1];
                    sum[2] += pa[2] - ps[2];
                    sum[3] += pa[3] - ps[3];
                }
            }

            // Vertical pass: tmp -> cur
            const size_t stride = static_cast<size_t>(w) * 4;
            for (int x = 0; x < w; ++x) {
                const size_t xoff = static_cast<size_t>(x) * 4;
                int sum[4] = {0, 0, 0, 0};
                for (int k = -radius; k <= radius; ++k) {
                    const int cy = std::clamp(k, 0, h - 1);
                    const uint8_t* px = tmp.data() + static_cast<size_t>(cy) * stride + xoff;
                    sum[0] += px[0]; sum[1] += px[1]; sum[2] += px[2]; sum[3] += px[3];
                }
                for (int y = 0; y < h; ++y) {
                    uint8_t* dst = cur.data() + static_cast<size_t>(y) * stride + xoff;
                    dst[0] = static_cast<uint8_t>(sum[0] / denom);
                    dst[1] = static_cast<uint8_t>(sum[1] / denom);
                    dst[2] = static_cast<uint8_t>(sum[2] / denom);
                    dst[3] = static_cast<uint8_t>(sum[3] / denom);

                    const int y_add = std::min(y + radius + 1, h - 1);
                    const int y_sub = std::max(y - radius, 0);
                    const uint8_t* pa = tmp.data() + static_cast<size_t>(y_add) * stride + xoff;
                    const uint8_t* ps = tmp.data() + static_cast<size_t>(y_sub) * stride + xoff;
                    sum[0] += pa[0] - ps[0];
                    sum[1] += pa[1] - ps[1];
                    sum[2] += pa[2] - ps[2];
                    sum[3] += pa[3] - ps[3];
                }
            }
        }
    }

    // Apply brightness multiplier (keeping premultiplied alpha invariant C <= A)
    const float br = std::clamp(bg_cached_brightness_, 0.1f, 2.0f);
    if (std::abs(br - 1.0f) > 0.001f) {
        const size_t n = cur.size();
        for (size_t i = 0; i < n; i += 4) {
            const float max_c = static_cast<float>(cur[i + 3]);
            cur[i + 0] = static_cast<uint8_t>(std::min(max_c, cur[i + 0] * br));
            cur[i + 1] = static_cast<uint8_t>(std::min(max_c, cur[i + 1] * br));
            cur[i + 2] = static_cast<uint8_t>(std::min(max_c, cur[i + 2] * br));
        }
    }

    const D2D1_BITMAP_PROPERTIES props = D2D1::BitmapProperties(
        D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED));
    (void)target_->CreateBitmap(D2D1::SizeU(bg_src_w_, bg_src_h_), cur.data(), bg_src_w_ * 4, props, &bg_bitmap_);
}

void Renderer::apply_backdrop_visual() {
    if (win_comp_) {
        win_comp_->set_blur(backdrop_blur_enabled_, backdrop_blur_radius_);
    }
}

void Renderer::update_backdrop(const AppConfig& config) {
    const bool enable_blur = config.transparent_background && config.backdrop == BackdropStyle::Blur;
    const float radius = std::clamp(config.backdrop_blur, 0.0f, 60.0f);
    if (enable_blur == backdrop_blur_enabled_ &&
        (!enable_blur || std::abs(radius - backdrop_blur_radius_) < 0.05f)) {
        return;
    }
    backdrop_blur_enabled_ = enable_blur;
    backdrop_blur_radius_ = radius;
    apply_backdrop_visual();
}

void Renderer::update_background(const AppConfig& config) {
    const bool path_changed = (config.background_image != bg_cached_path_);
    const bool fx_changed =
        std::abs(config.background_blur - bg_cached_blur_) > 0.01f ||
        std::abs(config.background_brightness - bg_cached_brightness_) > 0.005f;

    if (!path_changed && !fx_changed) return;

    bg_cached_path_ = config.background_image;
    bg_cached_blur_ = config.background_blur;
    bg_cached_brightness_ = config.background_brightness;

    if (bg_cached_path_.empty()) {
        bg_src_bgra_.clear();
        bg_src_w_ = 0;
        bg_src_h_ = 0;
        safe_release(bg_bitmap_);
        return;
    }

    if (path_changed) {
        if (!load_bg_source_wic(bg_cached_path_)) {
            safe_release(bg_bitmap_);
            return;
        }
    }
    rebuild_bg_gpu_bitmap();
}

void Renderer::draw_background_image(const AppConfig& config) {
    if (!bg_bitmap_ || config.background_opacity <= 0.001f || bg_src_w_ == 0 || bg_src_h_ == 0) return;

    const D2D1_SIZE_F sz = target_->GetSize();
    const D2D1_RECT_F vp = D2D1::RectF(0.0f, kTabBarHeight, sz.width, sz.height);
    const float vw = vp.right - vp.left;
    const float vh = vp.bottom - vp.top;
    if (vw <= 1.0f || vh <= 1.0f) return;

    const float iw = static_cast<float>(bg_src_w_);
    const float ih = static_cast<float>(bg_src_h_);

    D2D1_RECT_F src = D2D1::RectF(0.0f, 0.0f, iw, ih);
    D2D1_RECT_F dst = vp;

    if (config.background_fit == BackgroundFit::Cover) {
        const float scale = std::max(vw / iw, vh / ih);
        const float sw = vw / scale;
        const float sh = vh / scale;
        src = D2D1::RectF((iw - sw) * 0.5f, (ih - sh) * 0.5f, (iw + sw) * 0.5f, (ih + sh) * 0.5f);
    } else if (config.background_fit == BackgroundFit::Contain) {
        const float scale = std::min(vw / iw, vh / ih);
        const float dw = iw * scale;
        const float dh = ih * scale;
        dst = D2D1::RectF(
            vp.left + (vw - dw) * 0.5f,
            vp.top + (vh - dh) * 0.5f,
            vp.left + (vw + dw) * 0.5f,
            vp.top + (vh + dh) * 0.5f);
    }

    target_->DrawBitmap(
        bg_bitmap_, dst,
        std::clamp(config.background_opacity, 0.0f, 1.0f),
        D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
        src);
}

void Renderer::resize(uint32_t pixel_w, uint32_t pixel_h) {
    pixel_w_ = std::max<uint32_t>(1, pixel_w);
    pixel_h_ = std::max<uint32_t>(1, pixel_h);
    if (swap_chain_ && target_) {
        target_->SetTarget(nullptr);
        safe_release(backbuffer_bitmap_);
        const HRESULT hr = swap_chain_->ResizeBuffers(0, pixel_w_, pixel_h_, DXGI_FORMAT_UNKNOWN, 0);
        if (FAILED(hr) || !bind_swap_chain_bitmap()) {
            discard_device_resources();
        } else if (dcomp_device_) {
            (void)dcomp_device_->Commit();
        }
    }
}

void Renderer::set_dpi(float dpi) {
    dpi_ = std::clamp(dpi, 72.0f, 384.0f);
    if (target_) {
        if (swap_chain_) {
            (void)bind_swap_chain_bitmap();
        } else {
            target_->SetDpi(dpi_, dpi_);
        }
    }
}

bool Renderer::rebuild_fonts(const AppConfig& config) {
    if (!dwrite_factory_) return false;
    safe_release(font_regular_);
    safe_release(font_bold_);
    safe_release(font_italic_);
    safe_release(font_bold_italic_);
    safe_release(font_ui_);
    safe_release(font_ui_bold_);
    safe_release(font_ui_sub_);
    safe_release(font_ui_heading_);
    safe_release(font_ui_mono_);

    padding_dip_ = static_cast<float>(config.padding);
    const float dip_size = config.font_size * (96.0f / 72.0f);

    std::wstring family = utf8_to_wide(config.font_family);
    IDWriteFontCollection* coll = nullptr;
    if (SUCCEEDED(dwrite_factory_->GetSystemFontCollection(&coll)) && coll) {
        UINT32 idx = 0;
        BOOL exists = FALSE;
        if (FAILED(coll->FindFamilyName(family.c_str(), &idx, &exists)) || !exists) {
            family = utf8_to_wide(config.font_fallback);
            if (FAILED(coll->FindFamilyName(family.c_str(), &idx, &exists)) || !exists) {
                family = L"Consolas";
            }
        }
        coll->Release();
    }

    auto make_fmt = [&](const wchar_t* fam, DWRITE_FONT_WEIGHT w, DWRITE_FONT_STYLE s, float sz, IDWriteTextFormat** out) {
        if (FAILED(dwrite_factory_->CreateTextFormat(
                fam, nullptr, w, s, DWRITE_FONT_STRETCH_NORMAL, sz, L"en-us", out))) {
            return false;
        }
        (*out)->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        return true;
    };

    if (!make_fmt(family.c_str(), DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, dip_size, &font_regular_) ||
        !make_fmt(family.c_str(), DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STYLE_NORMAL, dip_size, &font_bold_) ||
        !make_fmt(family.c_str(), DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_ITALIC, dip_size, &font_italic_) ||
        !make_fmt(family.c_str(), DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STYLE_ITALIC, dip_size, &font_bold_italic_) ||
        !make_fmt(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, 13.0f, &font_ui_) ||
        !make_fmt(L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_FONT_STYLE_NORMAL, 13.0f, &font_ui_bold_) ||
        !make_fmt(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, 11.5f, &font_ui_sub_) ||
        !make_fmt(L"Segoe UI", DWRITE_FONT_WEIGHT_LIGHT, DWRITE_FONT_STYLE_NORMAL, 22.0f, &font_ui_heading_) ||
        !make_fmt(family.c_str(), DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, 12.0f, &font_ui_mono_)) {
        return false;
    }

    font_ui_->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    font_ui_bold_->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    font_ui_sub_->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    font_ui_heading_->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    font_ui_mono_->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);

    IDWriteTextLayout* layout = nullptr;
    if (SUCCEEDED(dwrite_factory_->CreateTextLayout(L"MMMMMMMMMM", 10, font_regular_, 1000.0f, 200.0f, &layout)) && layout) {
        DWRITE_TEXT_METRICS m{};
        if (SUCCEEDED(layout->GetMetrics(&m))) {
            cell_w_ = std::max(4.0f, m.widthIncludingTrailingWhitespace / 10.0f);
            cell_h_ = std::max(8.0f, std::ceil(m.height * config.line_height));
        }
        layout->Release();
    }
    return true;
}

RectF Renderer::viewport_rect_dip() const noexcept {
    const float dip_w = static_cast<float>(pixel_w_) * 96.0f / dpi_;
    const float dip_h = static_cast<float>(pixel_h_) * 96.0f / dpi_;
    return {0.0f, kTabBarHeight, std::max(1.0f, dip_w), std::max(kTabBarHeight + 1.0f, dip_h)};
}

void Renderer::compute_grid_size_for_rect(
    const AppConfig& config,
    RectF pane_rect,
    bool show_header,
    int& cols_out,
    int& rows_out) const noexcept {
    const float pad = static_cast<float>(config.padding);
    const float hdr = show_header ? kPaneHeaderHeight : 0.0f;
    const float usable_w = std::max(cell_w_, pane_rect.width() - 2.0f * pad);
    const float usable_h = std::max(cell_h_, pane_rect.height() - hdr - 2.0f * pad);
    cols_out = std::clamp(static_cast<int>(usable_w / cell_w_), 10, 500);
    rows_out = std::clamp(static_cast<int>(usable_h / cell_h_), 2, 200);
}

bool Renderer::dip_to_cell_in_rect(
    const AppConfig& config,
    RectF pane_rect,
    bool show_header,
    float dip_x,
    float dip_y,
    int& row_out,
    int& col_out) const noexcept {
    const float hdr = show_header ? kPaneHeaderHeight : 0.0f;
    if (dip_x < pane_rect.left || dip_x > pane_rect.right ||
        dip_y < pane_rect.top + hdr || dip_y > pane_rect.bottom) {
        return false;
    }
    const float pad = static_cast<float>(config.padding);
    col_out = std::max(0, static_cast<int>((dip_x - pane_rect.left - pad) / cell_w_));
    row_out = std::max(0, static_cast<int>((dip_y - (pane_rect.top + hdr) - pad) / cell_h_));
    return true;
}

PaneHeaderHit Renderer::hit_test_pane_header(
    RectF pane_rect,
    float dip_x,
    float dip_y) const noexcept {
    if (dip_x < pane_rect.left || dip_x > pane_rect.right ||
        dip_y < pane_rect.top || dip_y > pane_rect.top + kPaneHeaderHeight) {
        return PaneHeaderHit::None;
    }
    const float from_right = pane_rect.right - dip_x;
    if (from_right <= 24.0f) return PaneHeaderHit::ClosePane;
    if (from_right <= 48.0f) return PaneHeaderHit::SplitDown;
    if (from_right <= 72.0f) return PaneHeaderHit::SplitRight;
    return PaneHeaderHit::DragBar;
}

TabHitResult Renderer::hit_test_tab_bar(int px, int py, size_t tab_count, TopBarActions actions) const noexcept {
    const float x = px_to_dip(px);
    const float y = px_to_dip(py);
    if (y < 0.0f || y > kTabBarHeight) return {};

    const float dip_w = static_cast<float>(pixel_w_) * 96.0f / dpi_;

    // 1. Right-aligned window controls + Settings + Reconnect + SFTP (always take priority)
    const float close_l = dip_w - kWinBtnWidth;
    const float max_l = close_l - kWinBtnWidth;
    const float min_l = max_l - kWinBtnWidth;
    const float set_r = min_l - kRightDividerGap;
    const float set_l = set_r - kSettingsBtnWidth;

    if (x >= close_l && x <= dip_w) return {TabHitKind::WinClose, -1};
    if (x >= max_l && x < close_l)  return {TabHitKind::WinMaximize, -1};
    if (x >= min_l && x < max_l)    return {TabHitKind::WinMinimize, -1};
    if (x >= set_l && x <= set_r)   return {TabHitKind::SettingsButton, -1};

    float right_edge = set_l;
    if (actions.show_reconnect) {
        const float rec_r = right_edge - 2.0f;
        const float rec_l = rec_r - kReconnectBtnWidth;
        if (x >= rec_l && x <= rec_r) return {TabHitKind::ReconnectButton, -1};
        right_edge = rec_l;
    }
    if (actions.show_sftp) {
        const float sftp_r = right_edge - 4.0f;
        const float sftp_l = sftp_r - kSftpBtnWidth;
        if (x >= sftp_l && x <= sftp_r) return {TabHitKind::SftpButton, -1};
        right_edge = sftp_l;
    }

    // 2. Tabs + '+' button on the left
    const float tab_w = compute_tab_width(dip_w, tab_count, actions);
    const float tabs_end_x = kTabStartX + static_cast<float>(tab_count) * (tab_w + kTabGap);
    const float add_l = tabs_end_x + 2.0f;
    const float add_r = add_l + kNewBtnWidth;

    if (add_r < right_edge - 4.0f && x >= add_l && x <= add_r) {
        return {TabHitKind::NewTabButton, -1};
    }

    if (x >= kTabStartX && x < std::min(tabs_end_x, right_edge - 4.0f)) {
        const int idx = static_cast<int>((x - kTabStartX) / (tab_w + kTabGap));
        if (idx >= 0 && static_cast<size_t>(idx) < tab_count) {
            const float tab_left = kTabStartX + static_cast<float>(idx) * (tab_w + kTabGap);
            const float local_x = x - tab_left;
            if (local_x <= tab_w) {
                if (local_x >= tab_w - 24.0f && local_x <= tab_w - 4.0f) {
                    return {TabHitKind::TabClose, idx};
                }
                return {TabHitKind::TabSelect, idx};
            }
        }
    }
    return {};
}

int Renderer::tab_insert_index_at(float dip_x, size_t tab_count, TopBarActions actions) const noexcept {
    if (tab_count == 0) return 0;
    const float dip_w = static_cast<float>(pixel_w_) * 96.0f / dpi_;
    const float tab_w = compute_tab_width(dip_w, tab_count, actions);
    const float rel = dip_x - kTabStartX;
    if (rel <= 0.0f) return 0;
    const int idx = static_cast<int>((rel + (tab_w * 0.5f)) / (tab_w + kTabGap));
    return std::clamp(idx, 0, static_cast<int>(tab_count));
}

float Renderer::tab_slot_x(int insert_idx, size_t tab_count, TopBarActions actions) const noexcept {
    const float dip_w = static_cast<float>(pixel_w_) * 96.0f / dpi_;
    const float tab_w = compute_tab_width(dip_w, tab_count, actions);
    const int clamped = std::clamp(insert_idx, 0, static_cast<int>(tab_count));
    return kTabStartX + static_cast<float>(clamped) * (tab_w + kTabGap) - 2.0f;
}

D2D1_COLOR_F Renderer::to_d2d(Color c, float alpha_scale) noexcept {
    return D2D1::ColorF(
        static_cast<float>(c.r) / 255.0f,
        static_cast<float>(c.g) / 255.0f,
        static_cast<float>(c.b) / 255.0f,
        (static_cast<float>(c.a) / 255.0f) * alpha_scale);
}

void Renderer::draw_tab_bar(
    const AppConfig& config,
    const std::vector<TabVisual>& tabs,
    int insert_idx,
    TabHitResult tab_hover,
    TabHitKind caption_pressed,
    TopBarActions top_actions,
    bool window_focused,
    bool window_maximized) {
    const D2D1_SIZE_F sz = target_->GetSize();
    const float cy = kTabBarHeight * 0.5f;

    const bool use_alpha = config.transparent_background;
    const float bar_alpha = use_alpha ? std::clamp(config.opacity * 0.72f + 0.14f, 0.14f, 0.90f) : 1.0f;
    const float tab_alpha = use_alpha ? std::clamp(config.opacity * 0.65f + 0.10f, 0.10f, 0.88f) : 1.0f;

    // Unified integrated titlebar + tab bar background
    brush_->SetColor(to_d2d(config.colors.tab_bar_bg, bar_alpha));
    target_->FillRectangle(D2D1::RectF(0.0f, 0.0f, sz.width, kTabBarHeight), brush_);

    // Subtle bottom hairline across bar (active tab morphs seamlessly over it)
    brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.07f));
    target_->FillRectangle(D2D1::RectF(0.0f, kTabBarHeight - 1.0f, sz.width, kTabBarHeight), brush_);

    // Right-aligned window controls + Settings + Reconnect + SFTP coordinates
    const float close_l = sz.width - kWinBtnWidth;
    const float max_l = close_l - kWinBtnWidth;
    const float min_l = max_l - kWinBtnWidth;
    const float set_r = min_l - kRightDividerGap;
    const float set_l = set_r - kSettingsBtnWidth;

    float right_edge = set_l;
    float rec_l = 0.0f, rec_r = 0.0f;
    if (top_actions.show_reconnect) {
        rec_r = right_edge - 2.0f;
        rec_l = rec_r - kReconnectBtnWidth;
        right_edge = rec_l;
    }
    float sftp_l = 0.0f, sftp_r = 0.0f;
    if (top_actions.show_sftp) {
        sftp_r = right_edge - 4.0f;
        sftp_l = sftp_r - kSftpBtnWidth;
        right_edge = sftp_l;
    }

    const float tab_w = compute_tab_width(sz.width, tabs.size(), top_actions);
    float x = kTabStartX;

    for (size_t i = 0; i < tabs.size(); ++i) {
        if (x + 28.0f >= right_edge - 4.0f) break;
        const auto& t = tabs[i];
        const float draw_w = std::min(tab_w, (right_edge - 4.0f) - x);
        const D2D1_RECT_F rect = D2D1::RectF(x, 0.0f, x + draw_w, kTabBarHeight);
        const bool is_hovered_tab =
            (tab_hover.index == static_cast<int>(i)) &&
            (tab_hover.kind == TabHitKind::TabSelect || tab_hover.kind == TabHitKind::TabClose);
        const bool is_hovered_close =
            (tab_hover.index == static_cast<int>(i) && tab_hover.kind == TabHitKind::TabClose);

        const Color accent = t.has_accent ? t.accent : config.colors.accent;

        if (t.active) {
            // Morph active tab seamlessly into canvas below
            brush_->SetColor(to_d2d(config.colors.background, tab_alpha));
            target_->FillRectangle(rect, brush_);
            if (is_hovered_tab) {
                brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.035f));
                target_->FillRectangle(rect, brush_);
            }
            // Delicate side hairlines
            brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.06f));
            target_->FillRectangle(D2D1::RectF(x, 0.0f, x + 1.0f, kTabBarHeight - 2.0f), brush_);
            target_->FillRectangle(D2D1::RectF(x + draw_w - 1.0f, 0.0f, x + draw_w, kTabBarHeight - 2.0f), brush_);

            // Crisp Tabby-style bottom accent bar on active tab
            brush_->SetColor(to_d2d(accent));
            target_->FillRectangle(D2D1::RectF(x, kTabBarHeight - 2.0f, x + draw_w, kTabBarHeight), brush_);
        } else {
            if (is_hovered_tab) {
                brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.065f));
                target_->FillRectangle(rect, brush_);
            }
            // Subtle muted bottom accent indicator on inactive session tabs (like Tabby)
            if (!t.is_settings) {
                brush_->SetColor(to_d2d(accent, is_hovered_tab ? 0.55f : 0.30f));
                target_->FillRectangle(D2D1::RectF(x + 2.0f, kTabBarHeight - 1.5f, x + draw_w - 2.0f, kTabBarHeight), brush_);
            }
        }

        const float focus_alpha = window_focused ? 1.0f : 0.72f;
        if (t.is_settings) {
            brush_->SetColor(to_d2d((t.active || is_hovered_tab) ? config.colors.accent : config.colors.tab_inactive_fg, focus_alpha));
            const float gx = x + 14.0f;
            target_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(gx, cy), 4.0f, 4.0f), brush_, 1.25f);
            target_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(gx, cy), 1.3f, 1.3f), brush_);
        } else {
            Color dot_col{0x8B, 0x94, 0x9E, 0xFF};
            if (t.state == SessionState::Connected) dot_col = {0x3F, 0xB9, 0x50, 0xFF};
            else if (t.state == SessionState::Connecting || t.state == SessionState::Authenticating) dot_col = {0xD2, 0x99, 0x22, 0xFF};
            else if (t.state == SessionState::Error) dot_col = {0xFF, 0x7B, 0x72, 0xFF};

            brush_->SetColor(to_d2d(dot_col, focus_alpha));
            target_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(x + 14.0f, cy), 3.2f, 3.2f), brush_);
        }

        std::wstring wtitle = std::to_wstring(i + 1) + L"  " + utf8_to_wide(t.title.empty() ? "Session" : t.title);
        if (!t.is_settings && t.pane_count > 1) {
            wtitle += L" [" + std::to_wstring(t.pane_count) + L"]";
        }
        brush_->SetColor(to_d2d((t.active || is_hovered_tab) ? config.colors.tab_active_fg : config.colors.tab_inactive_fg, focus_alpha));
        const D2D1_RECT_F text_rc = D2D1::RectF(x + 24.0f, 0.0f, x + draw_w - 24.0f, kTabBarHeight - 1.0f);
        target_->DrawTextW(
            wtitle.c_str(), static_cast<UINT32>(wtitle.size()),
            t.active ? font_ui_bold_ : font_ui_,
            text_rc, brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        // Close '×' button with dedicated hover pill
        if (is_hovered_close) {
            const D2D1_RECT_F cbg = D2D1::RectF(x + draw_w - 23.0f, cy - 9.0f, x + draw_w - 5.0f, cy + 9.0f);
            brush_->SetColor(D2D1::ColorF(0.95f, 0.35f, 0.35f, 0.28f));
            target_->FillRoundedRectangle(D2D1::RoundedRect(cbg, 4.0f, 4.0f), brush_);
            brush_->SetColor(D2D1::ColorF(1.0f, 0.65f, 0.62f, 1.0f));
        } else {
            brush_->SetColor(to_d2d(is_hovered_tab ? config.colors.tab_active_fg : config.colors.tab_inactive_fg,
                                    (is_hovered_tab ? 0.85f : 0.55f) * focus_alpha));
        }
        const float cx = x + draw_w - 14.0f;
        target_->DrawLine(D2D1::Point2F(cx - 3.2f, cy - 3.2f), D2D1::Point2F(cx + 3.2f, cy + 3.2f), brush_, 1.25f);
        target_->DrawLine(D2D1::Point2F(cx + 3.2f, cy - 3.2f), D2D1::Point2F(cx - 3.2f, cy + 3.2f), brush_, 1.25f);

        x += tab_w + kTabGap;
    }

    // '+' New Connection button right after tabs (left-click Profiles, right-click PS/CMD/SSH)
    const float add_l = x + 2.0f;
    const float add_r = add_l + kNewBtnWidth;
    if (add_r < right_edge - 4.0f) {
        const bool hover_new = (tab_hover.kind == TabHitKind::NewTabButton);
        const D2D1_RECT_F add_rc = D2D1::RectF(add_l + 2.0f, 5.0f, add_r - 2.0f, kTabBarHeight - 5.0f);
        if (hover_new) {
            brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.12f));
            target_->FillRoundedRectangle(D2D1::RoundedRect(add_rc, 5.0f, 5.0f), brush_);
        }
        const float px = (add_rc.left + add_rc.right) * 0.5f;
        const float py = (add_rc.top + add_rc.bottom) * 0.5f;
        brush_->SetColor(to_d2d(hover_new ? config.colors.tab_active_fg : config.colors.tab_inactive_fg,
                                window_focused || hover_new ? 1.0f : 0.65f));
        target_->DrawLine(D2D1::Point2F(px - 5.0f, py), D2D1::Point2F(px + 5.0f, py), brush_, 1.5f);
        target_->DrawLine(D2D1::Point2F(px, py - 5.0f), D2D1::Point2F(px, py + 5.0f), brush_, 1.5f);
    }

    // ---- Right-aligned SFTP + Reconnect + Settings gear + Windows Caption Buttons ----
    const float right_alpha = window_focused ? 0.90f : 0.55f;

    // SFTP button (for SSH panes)
    if (top_actions.show_sftp) {
        const bool hover_sftp = (tab_hover.kind == TabHitKind::SftpButton);
        const D2D1_RECT_F sftp_rc = D2D1::RectF(sftp_l + 1.0f, 5.0f, sftp_r - 1.0f, kTabBarHeight - 5.0f);
        if (top_actions.sftp_active) {
            brush_->SetColor(to_d2d(config.colors.accent, hover_sftp ? 0.30f : 0.20f));
            target_->FillRoundedRectangle(D2D1::RoundedRect(sftp_rc, 5.0f, 5.0f), brush_);
            brush_->SetColor(to_d2d(config.colors.accent, 0.70f));
            target_->DrawRoundedRectangle(D2D1::RoundedRect(sftp_rc, 5.0f, 5.0f), brush_, 1.0f);
        } else if (hover_sftp) {
            brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.12f));
            target_->FillRoundedRectangle(D2D1::RoundedRect(sftp_rc, 5.0f, 5.0f), brush_);
        }
        const Color sftp_fg = top_actions.sftp_active
            ? config.colors.accent
            : (hover_sftp ? config.colors.tab_active_fg : config.colors.tab_inactive_fg);
        brush_->SetColor(to_d2d(sftp_fg, (hover_sftp || top_actions.sftp_active) ? 1.0f : right_alpha));
        // Compact vector folder icon
        const float fx = sftp_rc.left + 8.0f;
        target_->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(fx, cy - 4.0f, fx + 11.5f, cy + 4.5f), 1.5f, 1.5f), brush_, 1.25f);
        target_->DrawLine(D2D1::Point2F(fx + 1.0f, cy - 4.2f), D2D1::Point2F(fx + 5.0f, cy - 4.2f), brush_, 2.0f);
        target_->DrawTextW(L"SFTP", 4, font_ui_sub_,
                           D2D1::RectF(fx + 14.5f, sftp_rc.top, sftp_rc.right - 3.0f, sftp_rc.bottom), brush_);
    }

    // Reconnect button (circular arrow ↻)
    if (top_actions.show_reconnect) {
        const bool hover_rec = (tab_hover.kind == TabHitKind::ReconnectButton);
        const D2D1_RECT_F rec_rc = D2D1::RectF(rec_l + 2.0f, 5.0f, rec_r - 2.0f, kTabBarHeight - 5.0f);
        if (hover_rec) {
            brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.12f));
            target_->FillRoundedRectangle(D2D1::RoundedRect(rec_rc, 5.0f, 5.0f), brush_);
        }
        brush_->SetColor(to_d2d(hover_rec ? config.colors.tab_active_fg : config.colors.tab_inactive_fg,
                                hover_rec ? 1.0f : right_alpha));
        const float rcx = (rec_rc.left + rec_rc.right) * 0.5f;
        const float rcy = (rec_rc.top + rec_rc.bottom) * 0.5f;
        // Draw crisp open circular arrow using polyline segments + arrowhead
        constexpr int kSegs = 14;
        constexpr float kRad = 5.2f;
        constexpr float kStartAng = -0.35f;
        constexpr float kSweep = 4.95f;
        for (int s = 0; s < kSegs; ++s) {
            const float a0 = kStartAng + (kSweep * static_cast<float>(s)) / static_cast<float>(kSegs);
            const float a1 = kStartAng + (kSweep * static_cast<float>(s + 1)) / static_cast<float>(kSegs);
            target_->DrawLine(
                D2D1::Point2F(rcx + std::cos(a0) * kRad, rcy + std::sin(a0) * kRad),
                D2D1::Point2F(rcx + std::cos(a1) * kRad, rcy + std::sin(a1) * kRad),
                brush_, 1.4f);
        }
        const float ax = rcx + std::cos(kStartAng) * kRad;
        const float ay = rcy + std::sin(kStartAng) * kRad;
        target_->DrawLine(D2D1::Point2F(ax, ay), D2D1::Point2F(ax - 3.6f, ay - 0.6f), brush_, 1.4f);
        target_->DrawLine(D2D1::Point2F(ax, ay), D2D1::Point2F(ax + 0.4f, ay - 3.8f), brush_, 1.4f);
    }

    // Settings gear button
    const bool hover_set = (tab_hover.kind == TabHitKind::SettingsButton);
    const D2D1_RECT_F set_rc = D2D1::RectF(set_l + 3.0f, 5.0f, set_r - 3.0f, kTabBarHeight - 5.0f);
    if (hover_set) {
        brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.12f));
        target_->FillRoundedRectangle(D2D1::RoundedRect(set_rc, 5.0f, 5.0f), brush_);
    }
    brush_->SetColor(to_d2d(hover_set ? config.colors.tab_active_fg : config.colors.tab_inactive_fg,
                            hover_set ? 1.0f : right_alpha));
    const float gcx = (set_rc.left + set_rc.right) * 0.5f;
    const float gcy = (set_rc.top + set_rc.bottom) * 0.5f;
    target_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(gcx, gcy), 4.6f, 4.6f), brush_, 1.4f);
    target_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(gcx, gcy), 1.6f, 1.6f), brush_);
    for (int t = 0; t < 6; ++t) {
        const float ang = static_cast<float>(t) * 1.0471975f;
        const float dx = std::cos(ang), dy = std::sin(ang);
        target_->DrawLine(
            D2D1::Point2F(gcx + dx * 4.6f, gcy + dy * 4.6f),
            D2D1::Point2F(gcx + dx * 6.8f, gcy + dy * 6.8f), brush_, 1.4f);
    }

    // Subtle hairline separator between Settings and Window controls
    const float div_x = min_l - kRightDividerGap * 0.5f;
    brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.10f));
    target_->FillRectangle(D2D1::RectF(div_x, 10.0f, div_x + 1.0f, kTabBarHeight - 10.0f), brush_);

    // Minimize button (—)
    const bool hover_min = (tab_hover.kind == TabHitKind::WinMinimize);
    const bool press_min = (caption_pressed == TabHitKind::WinMinimize && hover_min);
    if (hover_min || press_min) {
        brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, press_min ? 0.15f : 0.09f));
        target_->FillRectangle(D2D1::RectF(min_l, 0.0f, max_l, kTabBarHeight), brush_);
    }
    brush_->SetColor(to_d2d(hover_min ? config.colors.tab_active_fg : config.colors.tab_inactive_fg,
                            hover_min ? 1.0f : right_alpha));
    const float min_cx = (min_l + max_l) * 0.5f;
    target_->DrawLine(D2D1::Point2F(min_cx - 5.0f, cy), D2D1::Point2F(min_cx + 5.0f, cy), brush_, 1.15f);

    // Maximize / Restore button (□ / ❐)
    const bool hover_max = (tab_hover.kind == TabHitKind::WinMaximize);
    const bool press_max = (caption_pressed == TabHitKind::WinMaximize && hover_max);
    if (hover_max || press_max) {
        brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, press_max ? 0.15f : 0.09f));
        target_->FillRectangle(D2D1::RectF(max_l, 0.0f, close_l, kTabBarHeight), brush_);
    }
    brush_->SetColor(to_d2d(hover_max ? config.colors.tab_active_fg : config.colors.tab_inactive_fg,
                            hover_max ? 1.0f : right_alpha));
    const float max_cx = (max_l + close_l) * 0.5f;
    if (window_maximized) {
        // Overlapping double square (Restore)
        target_->DrawRectangle(D2D1::RectF(max_cx - 5.0f, cy - 3.0f, max_cx + 3.0f, cy + 5.0f), brush_, 1.1f);
        target_->DrawLine(D2D1::Point2F(max_cx - 3.0f, cy - 5.0f), D2D1::Point2F(max_cx + 5.0f, cy - 5.0f), brush_, 1.1f);
        target_->DrawLine(D2D1::Point2F(max_cx + 5.0f, cy - 5.0f), D2D1::Point2F(max_cx + 5.0f, cy + 3.0f), brush_, 1.1f);
        target_->DrawLine(D2D1::Point2F(max_cx - 3.0f, cy - 5.0f), D2D1::Point2F(max_cx - 3.0f, cy - 3.0f), brush_, 1.1f);
        target_->DrawLine(D2D1::Point2F(max_cx + 3.0f, cy + 3.0f), D2D1::Point2F(max_cx + 5.0f, cy + 3.0f), brush_, 1.1f);
    } else {
        // Single crisp square (Maximize)
        target_->DrawRectangle(D2D1::RectF(max_cx - 4.8f, cy - 4.8f, max_cx + 4.8f, cy + 4.8f), brush_, 1.15f);
    }

    // Close button (×) with classic Windows 11 red hover
    const bool hover_cls = (tab_hover.kind == TabHitKind::WinClose);
    const bool press_cls = (caption_pressed == TabHitKind::WinClose && hover_cls);
    if (hover_cls || press_cls) {
        brush_->SetColor(press_cls
            ? D2D1::ColorF(0.62f, 0.13f, 0.08f, 1.0f)
            : D2D1::ColorF(0.769f, 0.169f, 0.110f, 1.0f));
        target_->FillRectangle(D2D1::RectF(close_l, 0.0f, sz.width, kTabBarHeight), brush_);
        brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 1.0f));
    } else {
        brush_->SetColor(to_d2d(config.colors.tab_inactive_fg, right_alpha));
    }
    const float cls_cx = (close_l + sz.width) * 0.5f;
    target_->DrawLine(D2D1::Point2F(cls_cx - 4.8f, cy - 4.8f), D2D1::Point2F(cls_cx + 4.8f, cy + 4.8f), brush_, 1.2f);
    target_->DrawLine(D2D1::Point2F(cls_cx + 4.8f, cy - 4.8f), D2D1::Point2F(cls_cx - 4.8f, cy + 4.8f), brush_, 1.2f);

    // Tab reorder insertion indicator bar
    if (insert_idx >= 0) {
        const float ix = tab_slot_x(insert_idx, tabs.size(), top_actions);
        brush_->SetColor(to_d2d(config.colors.accent));
        target_->FillRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(ix - 1.5f, 3.0f, ix + 1.5f, kTabBarHeight - 3.0f), 1.5f, 1.5f), brush_);
    }
}

void Renderer::draw_welcome(const AppConfig& config) {
    const D2D1_SIZE_F sz = target_->GetSize();
    const float cx = sz.width * 0.5f;
    const float cy = kTabBarHeight + (sz.height - kTabBarHeight) * 0.44f;

    const D2D1_RECT_F card = D2D1::RectF(cx - 250.0f, cy - 95.0f, cx + 250.0f, cy + 115.0f);
    brush_->SetColor(to_d2d(config.colors.tab_bar_bg, 0.92f));
    target_->FillRoundedRectangle(D2D1::RoundedRect(card, 10.0f, 10.0f), brush_);
    brush_->SetColor(to_d2d(config.colors.accent, 0.45f));
    target_->DrawRoundedRectangle(D2D1::RoundedRect(card, 10.0f, 10.0f), brush_, 1.0f);

    brush_->SetColor(to_d2d(config.colors.accent));
    const std::wstring header = L"ZeroTerm — Native Zero-Dependency C++20 SSH";
    target_->DrawTextW(header.c_str(), static_cast<UINT32>(header.size()), font_ui_bold_,
                       D2D1::RectF(card.left + 24.0f, card.top + 20.0f, card.right - 24.0f, card.top + 48.0f), brush_);

    brush_->SetColor(to_d2d(config.colors.foreground));
    const std::wstring body =
        L"• Click '+' or press Ctrl+Shift+P for SSH Profiles & Quick Connect\n"
        L"• Ctrl+Shift+D: Duplicate Tab  |  Ctrl+Shift+E / O: Split Right / Down\n"
        L"• Drag tabs to reorder, drop into viewport to split, or drag out for a new window\n"
        L"• Right-click any tab for Clone / Split / Move to New Window";
    target_->DrawTextW(body.c_str(), static_cast<UINT32>(body.size()), font_ui_,
                       D2D1::RectF(card.left + 24.0f, card.top + 56.0f, card.right - 24.0f, card.bottom - 16.0f), brush_);
}

void Renderer::draw_pane_header(const AppConfig& config, const PaneRenderItem& item) {
    const D2D1_RECT_F hrc = D2D1::RectF(item.rect.left, item.rect.top, item.rect.right, item.rect.top + kPaneHeaderHeight);

    const bool use_alpha = config.transparent_background;
    const float hdr_alpha = use_alpha
        ? (item.active ? std::clamp(config.opacity * 0.75f + 0.15f, 0.22f, 0.90f)
                       : std::clamp(config.opacity * 0.52f + 0.10f, 0.14f, 0.72f))
        : (item.active ? 0.98f : 0.72f);
    brush_->SetColor(to_d2d(config.colors.tab_bar_bg, hdr_alpha));
    target_->FillRectangle(hrc, brush_);

    if (item.active) {
        brush_->SetColor(to_d2d(config.colors.accent));
        target_->FillRectangle(D2D1::RectF(hrc.left, hrc.top, hrc.right, hrc.top + 2.0f), brush_);
    }

    // Status dot
    Color dot_col{0x8B, 0x94, 0x9E, 0xFF};
    if (item.state == SessionState::Connected) dot_col = {0x3F, 0xB9, 0x50, 0xFF};
    else if (item.state == SessionState::Connecting || item.state == SessionState::Authenticating) dot_col = {0xD2, 0x99, 0x22, 0xFF};
    else if (item.state == SessionState::Error) dot_col = {0xFF, 0x7B, 0x72, 0xFF};
    brush_->SetColor(to_d2d(dot_col));
    target_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(hrc.left + 12.0f, (hrc.top + hrc.bottom) * 0.5f), 3.0f, 3.0f), brush_);

    // Title
    const std::wstring wt = utf8_to_wide(item.title);
    brush_->SetColor(to_d2d(item.active ? config.colors.foreground : config.colors.tab_inactive_fg));
    target_->DrawTextW(wt.c_str(), static_cast<UINT32>(wt.size()), item.active ? font_ui_bold_ : font_ui_sub_,
                       D2D1::RectF(hrc.left + 22.0f, hrc.top, hrc.right - 74.0f, hrc.bottom),
                       brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);

    // Compact action icons: Split Right (|), Split Down (-), Close (x) with hover pills
    const float cy = (hrc.top + hrc.bottom) * 0.5f;
    const auto hhit = static_cast<PaneHeaderHit>(item.header_hover);

    // Split Right icon [|]
    const float sx = hrc.right - 60.0f;
    if (hhit == PaneHeaderHit::SplitRight) {
        brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f));
        target_->FillRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(sx - 10, hrc.top + 3, sx + 10, hrc.bottom - 3), 4.0f, 4.0f), brush_);
        brush_->SetColor(to_d2d(config.colors.tab_active_fg));
    } else {
        brush_->SetColor(to_d2d(config.colors.tab_inactive_fg));
    }
    target_->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(sx - 6, cy - 5, sx + 6, cy + 5), 1.5f, 1.5f), brush_, 1.1f);
    target_->DrawLine(D2D1::Point2F(sx, cy - 5), D2D1::Point2F(sx, cy + 5), brush_, 1.1f);

    // Split Down icon [-]
    const float dx = hrc.right - 36.0f;
    if (hhit == PaneHeaderHit::SplitDown) {
        brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f));
        target_->FillRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(dx - 10, hrc.top + 3, dx + 10, hrc.bottom - 3), 4.0f, 4.0f), brush_);
        brush_->SetColor(to_d2d(config.colors.tab_active_fg));
    } else {
        brush_->SetColor(to_d2d(config.colors.tab_inactive_fg));
    }
    target_->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(dx - 6, cy - 5, dx + 6, cy + 5), 1.5f, 1.5f), brush_, 1.1f);
    target_->DrawLine(D2D1::Point2F(dx - 6, cy), D2D1::Point2F(dx + 6, cy), brush_, 1.1f);

    // Close icon [×]
    const D2D1_RECT_F close_rc = D2D1::RectF(hrc.right - 22.0f, hrc.top + 3, hrc.right - 3.0f, hrc.bottom - 3);
    if (hhit == PaneHeaderHit::ClosePane) {
        brush_->SetColor(D2D1::ColorF(0.95f, 0.35f, 0.35f, 0.28f));
        target_->FillRoundedRectangle(D2D1::RoundedRect(close_rc, 4.0f, 4.0f), brush_);
        brush_->SetColor(D2D1::ColorF(1.0f, 0.65f, 0.62f, 1.0f));
    } else {
        brush_->SetColor(to_d2d(config.colors.tab_inactive_fg));
    }
    if (font_ui_) {
        const auto prev_align = font_ui_->GetTextAlignment();
        font_ui_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
        target_->DrawTextW(L"×", 1, font_ui_, D2D1::RectF(close_rc.left, hrc.top, close_rc.right, hrc.bottom), brush_);
        font_ui_->SetTextAlignment(prev_align);
    }

    brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.06f));
    target_->FillRectangle(D2D1::RectF(hrc.left, hrc.bottom - 1.0f, hrc.right, hrc.bottom), brush_);
}

void Renderer::draw_pane(
    const AppConfig& config,
    const PaneRenderItem& item,
    bool cursor_blink_on,
    bool window_focused) {
    if (!item.buffer) return;
    const TerminalBuffer& buf = *item.buffer;

    target_->PushAxisAlignedClip(to_d2d_rect(item.rect), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    if (item.show_header) {
        draw_pane_header(config, item);
    }

    const float pad = static_cast<float>(config.padding);
    const float origin_x = item.rect.left + pad;
    const float origin_y = item.rect.top + (item.show_header ? kPaneHeaderHeight : 0.0f) + pad;
    const int rows = buf.rows();
    const int cols = buf.cols();

    std::wstring run_text;
    run_text.reserve(static_cast<size_t>(cols) * 2);

    for (int r = 0; r < rows; ++r) {
        const auto row = buf.visible_row(r);
        if (row.empty()) continue;
        const int row_cols = std::min(cols, static_cast<int>(row.size()));
        const float y0 = origin_y + static_cast<float>(r) * cell_h_;
        const float y1 = y0 + cell_h_;

        // Pass 1: Batched background runs
        int c = 0;
        while (c < row_cols) {
            auto effective_bg = [&](int col) -> std::pair<bool, Color> {
                const Cell& cell = row[static_cast<size_t>(col)];
                if (buf.is_cell_selected(r, col)) {
                    return {true, config.colors.selection_bg};
                }
                const bool inv = (cell.attrs & CellAttr::Inverse) != 0;
                const uint32_t bg_packed = inv ? cell.fg : cell.bg;
                if (!inv && PackedColor::is_default(bg_packed)) {
                    return {false, config.colors.background};
                }
                return {true, config.colors.resolve(bg_packed, inv)};
            };

            auto [draw_bg, bg_col] = effective_bg(c);
            int run_end = c + 1;
            while (run_end < row_cols) {
                auto [d2, col2] = effective_bg(run_end);
                if (d2 != draw_bg || (draw_bg && !(col2 == bg_col))) break;
                ++run_end;
            }
            if (draw_bg) {
                brush_->SetColor(to_d2d(bg_col));
                target_->FillRectangle(
                    D2D1::RectF(
                        origin_x + static_cast<float>(c) * cell_w_, y0,
                        origin_x + static_cast<float>(run_end) * cell_w_, y1),
                    brush_);
            }
            c = run_end;
        }

        // Pass 2: Batched foreground text runs
        c = 0;
        while (c < row_cols) {
            const Cell& first = row[static_cast<size_t>(c)];
            if ((first.attrs & CellAttr::WideTrail) != 0) {
                ++c;
                continue;
            }

            const bool first_sel = buf.is_cell_selected(r, c);
            const bool first_inv = (first.attrs & CellAttr::Inverse) != 0;
            const bool first_hidden = (first.attrs & CellAttr::Hidden) != 0;
            const bool first_bold = (first.attrs & CellAttr::Bold) != 0;
            const bool first_italic = (first.attrs & CellAttr::Italic) != 0;
            const bool first_dim = (first.attrs & CellAttr::Dim) != 0;
            const bool first_ul = (first.attrs & CellAttr::Underline) != 0;
            const bool first_st = (first.attrs & CellAttr::Strikethrough) != 0;

            uint32_t fg_packed = first_inv ? first.bg : first.fg;
            if (first_bold && !first_inv && PackedColor::is_indexed(fg_packed) && PackedColor::index(fg_packed) < 8) {
                fg_packed = PackedColor::indexed(static_cast<uint8_t>(PackedColor::index(fg_packed) + 8));
            }
            Color fg_col = config.colors.resolve(fg_packed, !first_inv);
            if (first_sel) fg_col = config.colors.foreground;

            const bool is_wide = (first.attrs & CellAttr::WideLead) != 0;
            run_text.clear();
            int run_start = c;
            int run_cells = 0;

            if (is_wide) {
                if (!first_hidden) append_utf16(run_text, first.codepoint);
                run_cells = 2;
                c += 2;
            } else {
                while (c < row_cols) {
                    const Cell& cur = row[static_cast<size_t>(c)];
                    if ((cur.attrs & (CellAttr::WideLead | CellAttr::WideTrail)) != 0) break;
                    if (buf.is_cell_selected(r, c) != first_sel) break;
                    if (cur.fg != first.fg || cur.bg != first.bg || cur.attrs != first.attrs) break;
                    if (!first_hidden) append_utf16(run_text, cur.codepoint);
                    ++run_cells;
                    ++c;
                }
            }

            const float rx0 = origin_x + static_cast<float>(run_start) * cell_w_;
            const float rx1 = origin_x + static_cast<float>(run_start + run_cells) * cell_w_;
            const float alpha = first_dim ? 0.55f : 1.0f;

            bool has_ink = false;
            for (wchar_t ch : run_text) {
                if (ch != L' ') { has_ink = true; break; }
            }

            brush_->SetColor(to_d2d(fg_col, alpha));
            if (has_ink && !run_text.empty()) {
                IDWriteTextFormat* fmt = font_regular_;
                if (first_bold && first_italic) fmt = font_bold_italic_;
                else if (first_bold) fmt = font_bold_;
                else if (first_italic) fmt = font_italic_;

                target_->DrawTextW(
                    run_text.c_str(), static_cast<UINT32>(run_text.size()),
                    fmt, D2D1::RectF(rx0, y0, rx1 + cell_w_, y1 + 4.0f), brush_);
            }
            if (first_ul) {
                target_->FillRectangle(D2D1::RectF(rx0, y1 - 2.0f, rx1, y1 - 1.0f), brush_);
            }
            if (first_st) {
                const float mid = y0 + cell_h_ * 0.52f;
                target_->FillRectangle(D2D1::RectF(rx0, mid, rx1, mid + 1.0f), brush_);
            }
        }
    }

    // Pass 3: Cursor
    const bool pane_focused = window_focused && item.active;
    if (buf.viewport_offset() == 0 && buf.modes().cursor_visible) {
        const bool show_cursor = !config.cursor_blink || cursor_blink_on || !pane_focused;
        if (show_cursor) {
            const float cx0 = origin_x + static_cast<float>(buf.cursor_col()) * cell_w_;
            const float cy0 = origin_y + static_cast<float>(buf.cursor_row()) * cell_h_;
            const float cx1 = cx0 + cell_w_;
            const float cy1 = cy0 + cell_h_;

            brush_->SetColor(to_d2d(config.colors.cursor, pane_focused ? 0.85f : 0.40f));
            if (!pane_focused) {
                target_->DrawRectangle(D2D1::RectF(cx0 + 0.5f, cy0 + 0.5f, cx1 - 0.5f, cy1 - 0.5f), brush_, 1.2f);
            } else {
                switch (buf.cursor_style()) {
                case CursorStyle::Beam:
                    target_->FillRectangle(D2D1::RectF(cx0, cy0, cx0 + 2.0f, cy1), brush_);
                    break;
                case CursorStyle::Underline:
                    target_->FillRectangle(D2D1::RectF(cx0, cy1 - 2.5f, cx1, cy1), brush_);
                    break;
                case CursorStyle::Block:
                default:
                    target_->FillRectangle(D2D1::RectF(cx0, cy0, cx1, cy1), brush_);
                    const Cell& under = buf.cell_at(buf.cursor_row(), buf.cursor_col());
                    if (under.codepoint > ' ') {
                        std::wstring ch;
                        append_utf16(ch, under.codepoint);
                        brush_->SetColor(to_d2d(config.colors.background));
                        target_->DrawTextW(ch.c_str(), static_cast<UINT32>(ch.size()), font_regular_,
                                           D2D1::RectF(cx0, cy0, cx1 + cell_w_, cy1 + 4.0f), brush_);
                    }
                    break;
                }
            }
        }
    }

    // Pass 4: Scrollback badge & draggable overlay scrollbar
    const PaneScrollbarMetrics sb = compute_pane_scrollbar(item.rect, item.show_header, buf);

    if (buf.viewport_offset() > 0) {
        const std::wstring badge = L"-" + std::to_wstring(buf.viewport_offset()) + L" lines";
        const float top_y = item.rect.top + (item.show_header ? kPaneHeaderHeight : 0.0f) + 6.0f;
        const float right_edge = sb.visible ? (item.rect.right - 18.0f) : (item.rect.right - 8.0f);
        const D2D1_RECT_F rc = D2D1::RectF(right_edge - 100.0f, top_y, right_edge, top_y + 24.0f);
        brush_->SetColor(to_d2d(config.colors.tab_bar_bg, 0.92f));
        target_->FillRoundedRectangle(D2D1::RoundedRect(rc, 5.0f, 5.0f), brush_);
        brush_->SetColor(to_d2d(config.colors.accent));
        target_->DrawRoundedRectangle(D2D1::RoundedRect(rc, 5.0f, 5.0f), brush_, 1.0f);
        if (font_ui_sub_) {
            const auto prev_align = font_ui_sub_->GetTextAlignment();
            font_ui_sub_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
            target_->DrawTextW(badge.c_str(), static_cast<UINT32>(badge.size()), font_ui_sub_, rc, brush_);
            font_ui_sub_->SetTextAlignment(prev_align);
        }
    }

    if (sb.visible) {
        const bool active_sb = item.scrollbar_hovered || item.scrollbar_dragging;
        if (active_sb) {
            // Subtle translucent track backdrop on hover/drag
            const D2D1_RECT_F tr = D2D1::RectF(sb.track.left + 2.0f, sb.track.top, sb.track.right - 2.0f, sb.track.bottom);
            brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.045f));
            target_->FillRoundedRectangle(D2D1::RoundedRect(tr, 4.0f, 4.0f), brush_);
        }

        const float thumb_w = active_sb ? 7.5f : 5.0f;
        const float thumb_r = sb.track.right - 3.0f;
        const float thumb_l = thumb_r - thumb_w;
        const D2D1_RECT_F thumb_rc = D2D1::RectF(thumb_l, sb.thumb.top, thumb_r, sb.thumb.bottom);
        const float rad = thumb_w * 0.5f;

        if (item.scrollbar_dragging) {
            brush_->SetColor(to_d2d(config.colors.accent, 0.88f));
        } else if (item.scrollbar_hovered) {
            brush_->SetColor(to_d2d(config.colors.foreground, 0.46f));
        } else {
            brush_->SetColor(to_d2d(config.colors.foreground, 0.22f));
        }
        target_->FillRoundedRectangle(D2D1::RoundedRect(thumb_rc, rad, rad), brush_);
    }

    draw_status_banner(config, item.rect, item.state, item.status_message);

    target_->PopAxisAlignedClip();
}

PaneScrollbarMetrics Renderer::compute_pane_scrollbar(
    RectF pane_rect,
    bool show_header,
    const TerminalBuffer& buf) noexcept {
    PaneScrollbarMetrics m{};
    if (buf.modes().alt_screen) return m;
    const int sb_count = buf.scrollback_count();
    if (sb_count <= 0) return m;

    const float top = pane_rect.top + (show_header ? kPaneHeaderHeight : 0.0f) + 4.0f;
    const float bottom = pane_rect.bottom - 4.0f;
    const float track_h = bottom - top;
    if (track_h < 40.0f || pane_rect.width() < 60.0f) return m;

    const float rows = static_cast<float>(std::max(1, buf.rows()));
    const float total = rows + static_cast<float>(sb_count);
    const float thumb_h = std::clamp(track_h * (rows / total), 28.0f, track_h);
    const float travel = std::max(0.0f, track_h - thumb_h);

    // offset == 0 -> bottom (t = 1.0), offset == sb_count -> top (t = 0.0)
    const float t = 1.0f - (static_cast<float>(buf.viewport_offset()) / static_cast<float>(sb_count));
    const float thumb_top = top + std::clamp(t, 0.0f, 1.0f) * travel;

    m.visible = true;
    m.track = RectF{pane_rect.right - 14.0f, top, pane_rect.right, bottom};
    m.thumb = RectF{pane_rect.right - 11.0f, thumb_top, pane_rect.right - 3.0f, thumb_top + thumb_h};
    m.track_h = track_h;
    m.thumb_h = thumb_h;
    return m;
}

void Renderer::draw_status_banner(
    const AppConfig& config,
    RectF pane_rect,
    SessionState state,
    std::string_view message) {
    if (state == SessionState::Connected || state == SessionState::Idle || message.empty()) return;

    const D2D1_RECT_F bar = D2D1::RectF(
        pane_rect.left + 10.0f, pane_rect.bottom - 38.0f,
        pane_rect.right - 10.0f, pane_rect.bottom - 8.0f);

    Color border = config.colors.accent;
    if (state == SessionState::Error) border = {0xFF, 0x7B, 0x72, 0xFF};
    else if (state == SessionState::Connecting || state == SessionState::Authenticating) border = {0xD2, 0x99, 0x22, 0xFF};

    brush_->SetColor(to_d2d(config.colors.tab_bar_bg, 0.94f));
    target_->FillRoundedRectangle(D2D1::RoundedRect(bar, 6.0f, 6.0f), brush_);
    brush_->SetColor(to_d2d(border));
    target_->DrawRoundedRectangle(D2D1::RoundedRect(bar, 6.0f, 6.0f), brush_, 1.0f);

    std::string text(message);
    if (state == SessionState::Disconnected || state == SessionState::Error) {
        text += "  (Enter: reconnect · Ctrl+Shift+W: close)";
    }
    const std::wstring wmsg = utf8_to_wide(text);
    brush_->SetColor(to_d2d(config.colors.foreground));
    target_->DrawTextW(
        wmsg.c_str(), static_cast<UINT32>(wmsg.size()), font_ui_sub_,
        D2D1::RectF(bar.left + 10.0f, bar.top, bar.right - 10.0f, bar.bottom),
        brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

void Renderer::draw_drag_overlay(const AppConfig& config, const DragOverlay& overlay) {
    if (!overlay.active) return;

    if (overlay.has_drop_rect) {
        const D2D1_RECT_F dr = D2D1::RectF(
            overlay.drop_rect.left + 4.0f, overlay.drop_rect.top + 4.0f,
            overlay.drop_rect.right - 4.0f, overlay.drop_rect.bottom - 4.0f);
        brush_->SetColor(to_d2d(config.colors.accent, 0.18f));
        target_->FillRoundedRectangle(D2D1::RoundedRect(dr, 8.0f, 8.0f), brush_);
        brush_->SetColor(to_d2d(config.colors.accent, 0.90f));
        target_->DrawRoundedRectangle(D2D1::RoundedRect(dr, 8.0f, 8.0f), brush_, 2.0f);

        if (!overlay.drop_hint.empty()) {
            const float cx = (dr.left + dr.right) * 0.5f;
            const float cy = (dr.top + dr.bottom) * 0.5f;
            const D2D1_RECT_F pill = D2D1::RectF(cx - 72.0f, cy - 16.0f, cx + 72.0f, cy + 16.0f);
            brush_->SetColor(to_d2d(config.colors.tab_bar_bg, 0.94f));
            target_->FillRoundedRectangle(D2D1::RoundedRect(pill, 6.0f, 6.0f), brush_);
            brush_->SetColor(to_d2d(config.colors.accent));
            target_->DrawRoundedRectangle(D2D1::RoundedRect(pill, 6.0f, 6.0f), brush_, 1.2f);
            brush_->SetColor(to_d2d(config.colors.foreground));
            if (font_ui_bold_) {
                const auto prev_align = font_ui_bold_->GetTextAlignment();
                font_ui_bold_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
                target_->DrawTextW(
                    overlay.drop_hint.c_str(), static_cast<UINT32>(overlay.drop_hint.size()),
                    font_ui_bold_, pill, brush_);
                font_ui_bold_->SetTextAlignment(prev_align);
            }
        }
    }

    // Floating ghost pill near cursor
    if (!overlay.label.empty()) {
        const float px = overlay.cursor_x + 14.0f;
        const float py = overlay.cursor_y + 12.0f;
        const D2D1_RECT_F chip = D2D1::RectF(px, py, px + 190.0f, py + 28.0f);
        brush_->SetColor(to_d2d(config.colors.tab_bar_bg, 0.95f));
        target_->FillRoundedRectangle(D2D1::RoundedRect(chip, 6.0f, 6.0f), brush_);
        brush_->SetColor(to_d2d(config.colors.accent));
        target_->DrawRoundedRectangle(D2D1::RoundedRect(chip, 6.0f, 6.0f), brush_, 1.2f);
        brush_->SetColor(to_d2d(config.colors.foreground));
        const std::wstring wl = utf8_to_wide(overlay.label);
        target_->DrawTextW(
            wl.c_str(), static_cast<UINT32>(wl.size()), font_ui_sub_,
            D2D1::RectF(chip.left + 10.0f, chip.top, chip.right - 8.0f, chip.bottom),
            brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }
}

namespace {
constexpr float kCtxMenuPadY = 6.0f;
constexpr float kCtxMenuItemH = 30.0f;
constexpr float kCtxMenuSepH = 9.0f;
} // namespace

RectF Renderer::context_menu_bounds(const ContextMenu& menu) const noexcept {
    if (!menu.open || menu.items.empty()) return {};
    float h = kCtxMenuPadY * 2.0f;
    for (const auto& item : menu.items) {
        h += item.separator ? kCtxMenuSepH : kCtxMenuItemH;
    }
    const float dip_w = static_cast<float>(pixel_w_) * 96.0f / dpi_;
    const float dip_h = static_cast<float>(pixel_h_) * 96.0f / dpi_;
    const float w = std::min(menu.width, std::max(160.0f, dip_w - 16.0f));
    float x = menu.anchor_x;
    float y = menu.anchor_y;
    if (x + w > dip_w - 8.0f) x = std::max(8.0f, dip_w - w - 8.0f);
    if (y + h > dip_h - 8.0f) y = std::max(8.0f, dip_h - h - 8.0f);
    return {x, y, x + w, y + h};
}

int Renderer::hit_test_context_menu(const ContextMenu& menu, float dip_x, float dip_y) const noexcept {
    if (!menu.open || menu.items.empty()) return -1;
    const RectF rc = context_menu_bounds(menu);
    if (!rc.contains(dip_x, dip_y)) return -1;

    float y = rc.top + kCtxMenuPadY;
    for (size_t i = 0; i < menu.items.size(); ++i) {
        const auto& item = menu.items[i];
        const float ih = item.separator ? kCtxMenuSepH : kCtxMenuItemH;
        if (!item.separator && item.enabled && dip_y >= y && dip_y < y + ih) {
            return static_cast<int>(i);
        }
        y += ih;
    }
    return -1;
}

void Renderer::draw_context_menu(const AppConfig& config, const ContextMenu& menu) {
    if (!menu.open || menu.items.empty()) return;
    const RectF bounds = context_menu_bounds(menu);
    const D2D1_RECT_F mrc = to_d2d_rect(bounds);

    // Soft layered elevation shadow
    brush_->SetColor(D2D1::ColorF(0.0f, 0.0f, 0.0f, 0.28f));
    target_->FillRoundedRectangle(
        D2D1::RoundedRect(D2D1::RectF(mrc.left - 1.0f, mrc.top + 3.0f, mrc.right + 3.0f, mrc.bottom + 8.0f), 10.0f, 10.0f),
        brush_);
    brush_->SetColor(D2D1::ColorF(0.0f, 0.0f, 0.0f, 0.42f));
    target_->FillRoundedRectangle(
        D2D1::RoundedRect(D2D1::RectF(mrc.left + 1.0f, mrc.top + 2.0f, mrc.right + 2.0f, mrc.bottom + 4.0f), 9.0f, 9.0f),
        brush_);

    // Modern dark translucent card + crisp 1px border
    brush_->SetColor(to_d2d(config.colors.tab_bar_bg, 0.985f));
    target_->FillRoundedRectangle(D2D1::RoundedRect(mrc, 8.0f, 8.0f), brush_);
    brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f));
    target_->DrawRoundedRectangle(D2D1::RoundedRect(mrc, 8.0f, 8.0f), brush_, 1.0f);

    float y = mrc.top + kCtxMenuPadY;
    for (size_t i = 0; i < menu.items.size(); ++i) {
        const auto& item = menu.items[i];
        if (item.separator) {
            const float sy = y + kCtxMenuSepH * 0.5f;
            brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.08f));
            target_->FillRectangle(D2D1::RectF(mrc.left + 10.0f, sy, mrc.right - 10.0f, sy + 1.0f), brush_);
            y += kCtxMenuSepH;
            continue;
        }

        const D2D1_RECT_F irc = D2D1::RectF(mrc.left + 5.0f, y + 1.0f, mrc.right - 5.0f, y + kCtxMenuItemH - 1.0f);
        const bool hovered = (static_cast<int>(i) == menu.hover_index) && item.enabled;

        if (hovered) {
            if (item.danger) {
                brush_->SetColor(D2D1::ColorF(0.92f, 0.28f, 0.26f, 0.24f));
            } else {
                brush_->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.10f));
            }
            target_->FillRoundedRectangle(D2D1::RoundedRect(irc, 5.0f, 5.0f), brush_);
        }

        const float shortcut_w = item.shortcut.empty() ? 0.0f : 92.0f;
        if (item.danger) {
            brush_->SetColor(hovered
                ? D2D1::ColorF(1.0f, 0.56f, 0.54f, 1.0f)
                : D2D1::ColorF(0.98f, 0.46f, 0.44f, item.enabled ? 0.92f : 0.45f));
        } else {
            brush_->SetColor(to_d2d(hovered ? config.colors.foreground : config.colors.tab_active_fg,
                                    item.enabled ? (hovered ? 1.0f : 0.90f) : 0.40f));
        }
        target_->DrawTextW(
            item.label.c_str(), static_cast<UINT32>(item.label.size()), font_ui_,
            D2D1::RectF(irc.left + 10.0f, irc.top, irc.right - 10.0f - shortcut_w, irc.bottom),
            brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        if (!item.shortcut.empty()) {
            brush_->SetColor(to_d2d(config.colors.tab_inactive_fg, hovered ? 0.92f : 0.70f));
            font_ui_sub_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING);
            target_->DrawTextW(
                item.shortcut.c_str(), static_cast<UINT32>(item.shortcut.size()), font_ui_sub_,
                D2D1::RectF(irc.right - shortcut_w - 8.0f, irc.top, irc.right - 10.0f, irc.bottom),
                brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
            font_ui_sub_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
        }

        y += kCtxMenuItemH;
    }
}

void Renderer::render(
    const AppConfig& config,
    const std::vector<TabVisual>& tabs,
    const std::vector<PaneRenderItem>& panes,
    const std::vector<SplitterRenderItem>& splitters,
    SettingsView* active_settings,
    const ProfileStore* profiles,
    const SessionStore* sessions,
    std::string_view live_workspace_summary,
    SftpView* active_sftp,
    RectF sftp_rect,
    const DragOverlay& drag_overlay,
    const ContextMenu& context_menu,
    TabHitResult tab_hover,
    TabHitKind caption_pressed,
    TopBarActions top_actions,
    bool cursor_blink_on,
    bool window_focused,
    bool window_maximized) {
    if (!ensure_device_resources()) return;

    target_->BeginDraw();
    if (config.transparent_background) {
        // Clear to fully transparent premultiplied alpha so either Clear (No Blur) or
        // our GPU Gaussian-blurred HostBackdropBrush shows through cleanly, then overlay
        // a direct 1:1 theme tint at config.opacity while text stays 100% crisp.
        target_->Clear(D2D1::ColorF(0.0f, 0.0f, 0.0f, 0.0f));
        const float tint = std::clamp(config.opacity, 0.0f, 1.0f);
        if (tint > 0.001f) {
            const D2D1_SIZE_F sz = target_->GetSize();
            brush_->SetColor(to_d2d(config.colors.background, tint));
            target_->FillRectangle(D2D1::RectF(0.0f, 0.0f, sz.width, sz.height), brush_);
        }
    } else {
        target_->Clear(to_d2d(config.colors.background));
    }

    draw_background_image(config);
    draw_tab_bar(
        config, tabs,
        drag_overlay.active ? drag_overlay.tab_insert_idx : -1,
        tab_hover, caption_pressed, top_actions, window_focused, window_maximized);

    if (active_settings && profiles) {
        const D2D1_SIZE_F sz = target_->GetSize();
        SettingsFonts sf{font_ui_, font_ui_bold_, font_ui_sub_, font_ui_heading_, font_ui_mono_};
        active_settings->render(
            target_, brush_, sf,
            D2D1::RectF(0.0f, kTabBarHeight, sz.width, sz.height),
            config, *profiles, sessions, live_workspace_summary, cursor_blink_on && window_focused);
    } else if (!panes.empty()) {
        for (const auto& p : panes) {
            draw_pane(config, p, cursor_blink_on, window_focused);
        }
        for (const auto& sp : splitters) {
            brush_->SetColor(sp.highlighted ? to_d2d(config.colors.accent, 0.85f)
                                            : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.10f));
            target_->FillRectangle(to_d2d_rect(sp.rect), brush_);
        }
        if (active_sftp && sftp_rect.width() > 40.0f) {
            SettingsFonts sf{font_ui_, font_ui_bold_, font_ui_sub_, font_ui_heading_, font_ui_mono_};
            active_sftp->render(
                target_, brush_, sf,
                to_d2d_rect(sftp_rect),
                config, cursor_blink_on && window_focused);
        }
    } else {
        draw_welcome(config);
    }

    draw_drag_overlay(config, drag_overlay);
    draw_context_menu(config, context_menu);

    HRESULT hr = target_->EndDraw();
    if (SUCCEEDED(hr) && swap_chain_) {
        hr = swap_chain_->Present(0, 0);
    }
    if (hr == D2DERR_RECREATE_TARGET ||
        hr == DXGI_ERROR_DEVICE_REMOVED ||
        hr == DXGI_ERROR_DEVICE_RESET) {
        discard_device_resources();
    }
}

} // namespace zt::ui
