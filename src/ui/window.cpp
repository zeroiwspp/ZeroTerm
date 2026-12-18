#include "ui/window.hpp"
#include "core/secure_string.hpp"
#include "resource.h"
#include "ui/input.hpp"
#include "ui/profile_dialog.hpp"

#include <commdlg.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <windowsx.h>

#include <algorithm>
#include <array>
#include <cmath>

namespace zt::ui {

namespace {

constexpr UINT WM_ZT_DATA_READY = WM_APP + 1;
constexpr UINT WM_ZT_STATE_CHANGED = WM_APP + 2;
constexpr UINT WM_ZT_VERIFY_HOST_KEY = WM_APP + 3;
constexpr UINT WM_ZT_SECRET_PROMPT = WM_APP + 4;
constexpr UINT WM_ZT_SFTP_EVENT = WM_APP + 5;
constexpr UINT_PTR kTimerBlink = 1;
constexpr UINT_PTR kTimerSftpAnim = 2;

constexpr DWORD kDwmwaUseHostBackdropBrush = 17;
constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
constexpr DWORD kDwmwaWindowCornerPreference = 33;
constexpr DWORD kDwmwaSystemBackdropType = 38;
constexpr DWORD kDwmwcpRound = 2;
constexpr int kDwmSbtNone = 1;

constexpr UINT IDM_TAB_DUPLICATE = 2001;
constexpr UINT IDM_TAB_SPLIT_RIGHT = 2002;
constexpr UINT IDM_TAB_SPLIT_DOWN = 2003;
constexpr UINT IDM_TAB_MOVE_NEW_WIN = 2004;
constexpr UINT IDM_TAB_DUP_NEW_WIN = 2005;
constexpr UINT IDM_TAB_CLOSE = 2006;
constexpr UINT IDM_NEW_POWERSHELL = 2010;
constexpr UINT IDM_NEW_CMD = 2011;
constexpr UINT IDM_NEW_SSH_PROFILES = 2012;
constexpr UINT IDM_SFTP_OPEN = 2020;
constexpr UINT IDM_SFTP_DOWNLOAD = 2021;
constexpr UINT IDM_SFTP_DOWNLOAD_DIR = 2022;
constexpr UINT IDM_SFTP_DOWNLOAD_TAR = 2023;
constexpr UINT IDM_SFTP_RENAME = 2024;
constexpr UINT IDM_SFTP_DELETE = 2025;

std::optional<std::wstring> pick_local_folder(HWND owner, const wchar_t* title) {
    IFileOpenDialog* dlg = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg));
    if (FAILED(hr) || !dlg) return std::nullopt;

    DWORD opts = 0;
    if (SUCCEEDED(dlg->GetOptions(&opts))) {
        dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    }
    if (title) dlg->SetTitle(title);

    std::optional<std::wstring> result;
    if (SUCCEEDED(dlg->Show(owner))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dlg->GetResult(&item)) && item) {
            PWSTR path = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                result = std::wstring(path);
                CoTaskMemFree(path);
            }
            item->Release();
        }
    }
    dlg->Release();
    return result;
}

bool key_down(int vk) noexcept {
    return (GetKeyState(vk) & 0x8000) != 0;
}

std::wstring drop_zone_label(DropZone z) {
    switch (z) {
    case DropZone::Left:   return L"Split Left";
    case DropZone::Right:  return L"Split Right";
    case DropZone::Top:    return L"Split Top";
    case DropZone::Bottom: return L"Split Bottom";
    case DropZone::Center: return L"Swap / Merge";
    default:               return {};
    }
}

} // namespace

// ---- WindowManager ----

WindowManager& WindowManager::instance() {
    static WindowManager mgr;
    return mgr;
}

uint64_t WindowManager::next_id() noexcept {
    static std::atomic<uint64_t> counter{1};
    return counter.fetch_add(1, std::memory_order_relaxed);
}

MainWindow* WindowManager::create_window(
    HINSTANCE hinst,
    int ncmdshow,
    std::optional<SshProfile> initial_profile,
    std::optional<POINT> screen_pos) {
    auto win = std::make_unique<MainWindow>();
    MainWindow* raw = win.get();
    if (!raw->create(hinst, ncmdshow, std::move(initial_profile), nullptr, screen_pos)) {
        return nullptr;
    }
    windows_.push_back(std::move(win));
    return raw;
}

MainWindow* WindowManager::create_window_with_tab(
    HINSTANCE hinst,
    std::unique_ptr<Tab> tab,
    POINT screen_pos) {
    auto win = std::make_unique<MainWindow>();
    MainWindow* raw = win.get();
    if (!raw->create(hinst, SW_SHOW, std::nullopt, std::move(tab), screen_pos)) {
        return nullptr;
    }
    windows_.push_back(std::move(win));
    return raw;
}

void WindowManager::on_window_destroyed(MainWindow* win) {
    auto it = std::find_if(windows_.begin(), windows_.end(), [&](const auto& ptr) {
        return ptr.get() == win;
    });
    if (it != windows_.end()) {
        windows_.erase(it);
    }
    if (windows_.empty()) {
        PostQuitMessage(0);
    }
}

MainWindow* WindowManager::find_window_at(POINT screen_pt) const noexcept {
    // Prefer top-most ZeroTerm window in Z-order
    HWND top = WindowFromPoint(screen_pt);
    HWND root = top ? GetAncestor(top, GA_ROOT) : nullptr;
    for (const auto& w : windows_) {
        if (w->hwnd() == root) return w.get();
    }
    for (const auto& w : windows_) {
        RECT rc{};
        if (GetWindowRect(w->hwnd(), &rc) && PtInRect(&rc, screen_pt)) {
            return w.get();
        }
    }
    return nullptr;
}

void WindowManager::clear_all_drag_overlays() {
    for (auto& w : windows_) {
        w->clear_drag_overlay();
    }
}

int WindowManager::run_message_loop() {
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}

// ---- MainWindow ----

MainWindow::MainWindow()
    : profiles_(ConfigManager::profiles_path()),
      sessions_(ConfigManager::sessions_path()) {}

MainWindow::~MainWindow() {
    closing_.store(true, std::memory_order_release);
    for (auto& t : tabs_) {
        if (!t->is_settings && t->root) {
            t->root->for_each_pane([](Pane& p) {
                p.owner_hwnd.store(nullptr, std::memory_order_release);
                p.disconnect();
            });
        }
    }
    tabs_.clear();
    renderer_.shutdown();
}

void MainWindow::apply_dwm_backdrop() {
    if (!hwnd_) return;
    BOOL dark = TRUE;
    (void)DwmSetWindowAttribute(hwnd_, kDwmwaUseImmersiveDarkMode, &dark, sizeof(dark));

    DWORD corner = kDwmwcpRound;
    (void)DwmSetWindowAttribute(hwnd_, kDwmwaWindowCornerPreference, &corner, sizeof(corner));

    // Allow our Windows.UI.Composition HostBackdropBrush to sample pixels behind the HWND
    // for real-time configurable GPU Gaussian blur, while keeping OS system backdrops disabled.
    BOOL use_host_backdrop = TRUE;
    (void)DwmSetWindowAttribute(hwnd_, kDwmwaUseHostBackdropBrush, &use_host_backdrop, sizeof(use_host_backdrop));

    int backdrop = kDwmSbtNone;
    (void)DwmSetWindowAttribute(hwnd_, kDwmwaSystemBackdropType, &backdrop, sizeof(backdrop));

    // Keeping {0, 0, 1, 0} eliminates ghost native caption buttons while preserving
    // crisp Windows 11 rounded corners, 1px frame border, drop shadow, and Aero Snap.
    const MARGINS margins{0, 0, 1, 0};
    (void)DwmExtendFrameIntoClientArea(hwnd_, &margins);
}

bool MainWindow::create(
    HINSTANCE hinst,
    int ncmdshow,
    std::optional<SshProfile> initial_profile,
    std::unique_ptr<Tab> adopted_tab,
    std::optional<POINT> screen_pos) {
    hinst_ = hinst;
    ConfigManager::ensure_dirs();
    config_ = ConfigManager::load_default();
    (void)profiles_.load();
    (void)sessions_.load();

    static bool class_registered = false;
    if (!class_registered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS;
        wc.lpfnWndProc = wnd_proc;
        wc.hInstance = hinst;
        wc.hIcon = static_cast<HICON>(LoadImageW(
            hinst, MAKEINTRESOURCEW(IDI_ZEROTERM), IMAGE_ICON,
            GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
        wc.hIconSm = static_cast<HICON>(LoadImageW(
            hinst, MAKEINTRESOURCEW(IDI_ZEROTERM), IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.lpszClassName = L"ZeroTermMainWindow";
        RegisterClassExW(&wc);
        class_registered = true;
    }

    const int init_w = std::clamp(config_.cols * 9 + config_.padding * 2 + 24, 780, 1920);
    const int init_h = std::clamp(config_.rows * 19 + static_cast<int>(Renderer::kTabBarHeight) + config_.padding * 2 + 44, 520, 1200);
    const int pos_x = screen_pos.has_value() ? std::max(0L, screen_pos->x - 100L) : CW_USEDEFAULT;
    const int pos_y = screen_pos.has_value() ? std::max(0L, screen_pos->y - 20L) : CW_USEDEFAULT;

    hwnd_ = CreateWindowExW(
        WS_EX_NOREDIRECTIONBITMAP, L"ZeroTermMainWindow", L"ZeroTerm",
        WS_OVERLAPPEDWINDOW,
        pos_x, pos_y, init_w, init_h,
        nullptr, nullptr, hinst, this);
    if (!hwnd_) return false;

    apply_dwm_backdrop();
    // Force WM_NCCALCSIZE before initializing Direct2D so client rect matches the integrated titlebar
    SetWindowPos(hwnd_, nullptr, 0, 0, 0, 0,
                 SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);

    if (!renderer_.initialize(hwnd_, config_)) {
        return false;
    }
    DragAcceptFiles(hwnd_, TRUE);

    ShowWindow(hwnd_, ncmdshow);
    UpdateWindow(hwnd_);
    SetTimer(hwnd_, kTimerBlink, 530, nullptr);

    if (adopted_tab) {
        adopt_tab(std::move(adopted_tab));
    } else if (initial_profile.has_value()) {
        open_tab_for_profile(*initial_profile);
    } else if (WindowManager::instance().empty() && config_.auto_restore_session && !sessions_.all().empty()) {
        if (const SavedSession* auto_s = sessions_.startup_auto_session()) {
            restore_session(*auto_s);
        } else {
            open_or_focus_settings_tab(SettingsCategory::Sessions);
            if (Tab* t = active_tab(); t && t->is_settings && t->settings_view) {
                t->settings_view->set_startup_chooser(true);
            }
        }
    } else {
        open_or_focus_settings_tab(SettingsCategory::Profiles);
    }
    update_window_title();
    request_repaint();
    return true;
}

Tab* MainWindow::active_tab() noexcept {
    if (tabs_.empty() || active_idx_ >= tabs_.size()) return nullptr;
    return tabs_[active_idx_].get();
}

Pane* MainWindow::active_pane() noexcept {
    Tab* t = active_tab();
    if (!t || t->is_settings) return nullptr;
    return t->active_pane();
}

Pane* MainWindow::find_pane_by_id(uint64_t pane_id) noexcept {
    for (auto& t : tabs_) {
        if (!t->is_settings && t->root) {
            if (auto* n = PaneNode::find_leaf_node(t->root.get(), pane_id)) {
                return n->pane.get();
            }
        }
    }
    return nullptr;
}

void MainWindow::request_repaint() noexcept {
    if (hwnd_) InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::update_window_title() {
    if (!hwnd_) return;
    std::string title = config_.title_format;
    if (Tab* tab = active_tab()) {
        if (tab->is_settings) {
            title = "Settings — ZeroTerm";
        } else if (const Pane* p = tab->active_pane()) {
            const std::string& remote = p->buffer.title();
            if (p->profile.is_local()) {
                const std::string base = !p->pty_session.shell_name().empty()
                                             ? p->pty_session.shell_name()
                                             : p->profile.name;
                if (!remote.empty()) {
                    title = remote + " — ZeroTerm";
                } else {
                    title = base + " — ZeroTerm";
                }
            } else if (!remote.empty()) {
                title = "[" + p->profile.name + "] " + remote + " — ZeroTerm";
            } else {
                title = p->profile.name + " (" + p->profile.host + ") — ZeroTerm";
            }
        }
    }
    SetWindowTextW(hwnd_, utf8_to_wide(title).c_str());
}

void MainWindow::rebind_pane_callbacks(Pane& pane) {
    pane.owner_hwnd.store(hwnd_, std::memory_order_release);
    Pane* raw = &pane;

    raw->parser.on_reply = [raw](std::string_view reply) {
        raw->send(reply);
    };
    raw->buffer.on_title_changed = [raw](std::string_view new_title) {
        if (HWND h = raw->owner_hwnd.load(std::memory_order_acquire)) {
            if (auto* self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(h, GWLP_USERDATA))) {
                if (raw->sftp_view && !raw->profile.is_local()) {
                    auto det = ssh::sftp_detect_target_from_title(new_title, raw->profile.host, raw->profile.username);
                    raw->sftp_view->set_detected_jump_target(det.value_or(""));
                }
                self->update_window_title();
                self->request_repaint();
            }
        }
    };
    raw->buffer.on_bell = [raw]() {
        if (HWND h = raw->owner_hwnd.load(std::memory_order_acquire)) {
            if (auto* self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(h, GWLP_USERDATA))) {
                if (self->config_.mute_bell) return;
            }
        }
        MessageBeep(MB_OK);
    };
    raw->buffer.on_clipboard_write = [raw](std::string_view text) {
        if (HWND h = raw->owner_hwnd.load(std::memory_order_acquire)) {
            if (auto* self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(h, GWLP_USERDATA))) {
                if (self->config_.allow_osc52_clipboard) {
                    (void)clipboard_write_utf8(h, text);
                }
            }
        }
    };
}

std::unique_ptr<Pane> MainWindow::create_and_connect_pane(const SshProfile& profile, int cols, int rows) {
    auto pane = std::make_unique<Pane>(
        WindowManager::next_id(), hwnd_, profile, cols, rows, config_.scrollback_lines);
    pane->buffer.set_cursor_style(config_.cursor_style);
    rebind_pane_callbacks(*pane);
    connect_pane(*pane);
    return pane;
}

void MainWindow::connect_pane(Pane& pane) {
    Pane* raw = &pane;
    const uint64_t pid = pane.id;
    pane.last_sent_cols = pane.buffer.cols();
    pane.last_sent_rows = pane.buffer.rows();

    auto on_data = [raw, pid]() {
        HWND h = raw->owner_hwnd.load(std::memory_order_acquire);
        if (!h) return;
        bool expected = false;
        if (raw->rx_notify_pending.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
            PostMessageW(h, WM_ZT_DATA_READY, static_cast<WPARAM>(pid), 0);
        }
    };

    auto on_state = [raw, pid](SessionState s, std::string_view msg) {
        HWND h = raw->owner_hwnd.load(std::memory_order_acquire);
        if (!h) return;
        auto* upd = new StateUpdateMsg{pid, s, std::string(msg)};
        if (!PostMessageW(h, WM_ZT_STATE_CHANGED, 0, reinterpret_cast<LPARAM>(upd))) {
            delete upd;
        }
    };

    if (pane.profile.is_local()) {
        ConPtyCallbacks pcb;
        pcb.on_data_ready = std::move(on_data);
        pcb.on_state_changed = std::move(on_state);
        pane.state = SessionState::Connecting;
        pane.status_msg = "Starting " + pane.profile.name + "...";
        pane.pty_session.start(pane.profile.kind, pane.buffer.cols(), pane.buffer.rows(), std::move(pcb));
        return;
    }

    SshCallbacks cb;
    cb.on_data_ready = std::move(on_data);
    cb.on_state_changed = std::move(on_state);
    cb.on_sftp_event = [raw, pid](SftpEvent ev) {
        HWND h = raw->owner_hwnd.load(std::memory_order_acquire);
        if (!h) return;
        auto* msg = new SftpEventMsg{pid, std::move(ev)};
        if (!PostMessageW(h, WM_ZT_SFTP_EVENT, 0, reinterpret_cast<LPARAM>(msg))) {
            delete msg;
        }
    };

    cb.on_verify_host_key = [raw](const HostKeyInfo& info) -> bool {
        HWND h = raw->owner_hwnd.load(std::memory_order_acquire);
        if (!h) return false;
        HostKeyPromptReq req{&info, false};
        SendMessageW(h, WM_ZT_VERIFY_HOST_KEY, 0, reinterpret_cast<LPARAM>(&req));
        return req.trusted;
    };

    cb.on_secret_prompt = [raw](
        std::string_view title,
        std::string_view msg,
        bool allow_remember,
        bool& remember_out) -> std::optional<SecureString> {
        HWND h = raw->owner_hwnd.load(std::memory_order_acquire);
        if (!h) return std::nullopt;
        SecretPromptReq req{title, msg, allow_remember, false, std::nullopt};
        SendMessageW(h, WM_ZT_SECRET_PROMPT, 0, reinterpret_cast<LPARAM>(&req));
        remember_out = req.remember;
        return std::move(req.result);
    };

    pane.state = SessionState::Connecting;
    pane.status_msg = "Connecting to " + pane.profile.host + "...";
    SshProfile effective_profile = pane.profile;
    // Enforce global strict_host_key_checking as a security floor across all profiles
    effective_profile.strict_host_key = pane.profile.strict_host_key || config_.strict_host_key_checking;
    auto jump_chain = profiles_.resolve_jump_chain(effective_profile, config_.strict_host_key_checking);
    pane.ssh_session.connect(
        effective_profile,
        config_.term,
        pane.buffer.cols(),
        pane.buffer.rows(),
        config_.connect_timeout_sec,
        wide_to_utf8(ConfigManager::known_hosts_path().wstring()),
        std::move(cb),
        std::move(jump_chain));
}

TopBarActions MainWindow::current_top_actions() const noexcept {
    TopBarActions a{};
    if (tabs_.empty() || active_idx_ >= tabs_.size()) return a;
    const Tab* t = tabs_[active_idx_].get();
    if (!t || t->is_settings || !t->root) return a;
    Pane* p = const_cast<Tab*>(t)->active_pane();
    if (!p) return a;
    a.show_reconnect = true;
    if (!p->profile.is_local()) {
        a.show_sftp = true;
        a.sftp_active = p->sftp_open;
    }
    return a;
}

SftpView* MainWindow::active_sftp_view() noexcept {
    Pane* p = active_pane();
    if (!p || p->profile.is_local() || !p->sftp_open) return nullptr;
    return p->sftp_view.get();
}

RectF MainWindow::current_sftp_rect() const noexcept {
    if (tabs_.empty() || active_idx_ >= tabs_.size()) return {};
    const Tab* t = tabs_[active_idx_].get();
    if (!t || t->is_settings || !t->root) return {};
    const Pane* p = const_cast<Tab*>(t)->active_pane();
    if (!p || p->profile.is_local() || !p->sftp_open) return {};
    const RectF vp = renderer_.viewport_rect_dip();
    const float max_w = std::max(SftpView::kMinWidth, vp.width() - 220.0f);
    const float dw = std::clamp(sftp_drawer_width_, SftpView::kMinWidth, max_w);
    if (vp.width() < SftpView::kMinWidth + 120.0f) return {};
    return {vp.right - dw, vp.top, vp.right, vp.bottom};
}

void MainWindow::ensure_sftp_view(Pane& pane) {
    if (!pane.sftp_view) {
        pane.sftp_view = std::make_unique<SftpView>();
    }
    const std::string host_lbl = pane.profile.username.empty()
        ? pane.profile.host
        : (pane.profile.username + "@" + pane.profile.host);
    pane.sftp_view->set_host_label(host_lbl);
    if (auto det = ssh::sftp_detect_target_from_title(pane.buffer.title(), pane.profile.host, pane.profile.username)) {
        pane.sftp_view->set_detected_jump_target(*det);
    } else {
        pane.sftp_view->set_detected_jump_target({});
    }

    const uint64_t pid = pane.id;
    SftpCallbacks cb;
    cb.on_navigate = [this, pid](const std::string& dir) {
        if (Pane* p = find_pane_by_id(pid)) {
            p->ssh_session.sftp_list_dir(dir);
        }
    };
    cb.on_download = [this, pid](const std::string& remote_path, const std::string& suggested_name) {
        Pane* p = find_pane_by_id(pid);
        if (!p) return;
        const std::string safe_name = ssh::sftp_sanitize_windows_filename(suggested_name);
        std::wstring wname = utf8_to_wide(safe_name);
        wchar_t file_buf[4096]{};
        const size_t copy_n = std::min<size_t>(wname.size(), std::size(file_buf) - 1);
        std::copy_n(wname.data(), copy_n, file_buf);

        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFile = file_buf;
        ofn.nMaxFile = static_cast<DWORD>(std::size(file_buf));
        ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
        if (GetSaveFileNameW(&ofn)) {
            p->ssh_session.sftp_download(remote_path, file_buf);
        }
    };
    cb.on_upload_pick = [this, pid](const std::string& remote_dir) {
        Pane* p = find_pane_by_id(pid);
        if (!p) return;
        std::vector<wchar_t> buf(65536, L'\0');
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFile = buf.data();
        ofn.nMaxFile = static_cast<DWORD>(buf.size());
        ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
        ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
        if (!GetOpenFileNameW(&ofn)) return;

        const wchar_t* cur = buf.data();
        const std::wstring first = cur;
        cur += first.size() + 1;
        if (*cur == L'\0') {
            // Single file selected
            const std::filesystem::path fp(first);
            const std::string fname = wide_to_utf8(fp.filename().wstring());
            if (ssh::sftp_is_safe_entry_name(fname)) {
                p->ssh_session.sftp_upload(first, ssh::sftp_join_remote_path(remote_dir, fname));
            }
        } else {
            // Multiple files selected: first = directory, followed by null-separated filenames
            const std::filesystem::path dir_path(first);
            while (*cur != L'\0') {
                const std::wstring fn = cur;
                cur += fn.size() + 1;
                const std::filesystem::path full = dir_path / fn;
                const std::string fname = wide_to_utf8(fn);
                if (ssh::sftp_is_safe_entry_name(fname)) {
                    p->ssh_session.sftp_upload(full.wstring(), ssh::sftp_join_remote_path(remote_dir, fname));
                }
            }
        }
    };
    cb.on_mkdir = [this, pid](const std::string& remote_path) {
        if (Pane* p = find_pane_by_id(pid)) {
            p->ssh_session.sftp_mkdir(remote_path);
        }
    };
    cb.on_delete = [this, pid](const std::string& remote_path, bool is_dir) {
        if (Pane* p = find_pane_by_id(pid)) {
            p->ssh_session.sftp_delete(remote_path, is_dir);
        }
    };
    cb.on_rename = [this, pid](const std::string& old_p, const std::string& new_p) {
        if (Pane* p = find_pane_by_id(pid)) {
            p->ssh_session.sftp_rename(old_p, new_p);
        }
    };
    cb.on_set_jump_target = [this, pid](const std::string& target) {
        if (Pane* p = find_pane_by_id(pid)) {
            p->ssh_session.sftp_set_jump_target(target);
        }
    };
    cb.on_cancel_transfer = [this, pid]() {
        if (Pane* p = find_pane_by_id(pid)) {
            p->ssh_session.sftp_cancel_transfer();
        }
    };
    cb.on_close = [this, pid]() {
        if (Pane* p = find_pane_by_id(pid)) {
            p->sftp_open = false;
            p->ssh_session.sftp_close();
            if (Tab* t = active_tab()) resize_tab_panes(*t);
            request_repaint();
        }
    };
    pane.sftp_view->set_callbacks(std::move(cb));
}

void MainWindow::toggle_active_sftp() {
    Pane* p = active_pane();
    if (!p || p->profile.is_local()) return;
    if (p->sftp_open) {
        p->sftp_open = false;
        p->ssh_session.sftp_close();
    } else {
        ensure_sftp_view(*p);
        p->sftp_open = true;
        if (p->state == SessionState::Connected) {
            p->sftp_view->set_loading(true);
            p->ssh_session.sftp_list_dir(p->sftp_view->current_path());
        } else {
            SftpEvent ev;
            ev.kind = SftpEvent::Kind::Error;
            ev.message = "Waiting for SSH connection...";
            p->sftp_view->apply_event(ev);
        }
    }
    if (Tab* t = active_tab()) resize_tab_panes(*t);
    request_repaint();
}

void MainWindow::reconnect_active_pane() {
    Pane* p = active_pane();
    if (!p) return;
    const bool reopen_sftp = p->sftp_open && !p->profile.is_local();
    if (p->sftp_view) p->sftp_view->reset();
    p->sftp_open = false;
    p->disconnect();
    p->buffer.clear_selection();
    p->buffer.reset_viewport_scroll();
    connect_pane(*p);
    if (reopen_sftp) {
        ensure_sftp_view(*p);
        p->sftp_open = true;
        p->sftp_view->set_loading(true);
        p->ssh_session.sftp_list_dir(".");
    }
    if (Tab* t = active_tab()) resize_tab_panes(*t);
    update_window_title();
    request_repaint();
}

void MainWindow::open_tab_for_profile(const SshProfile& profile) {
    int cols = config_.cols, rows = config_.rows;
    renderer_.compute_grid_size_for_rect(config_, renderer_.viewport_rect_dip(), false, cols, rows);

    auto pane = create_and_connect_pane(profile, cols, rows);
    auto tab = std::make_unique<Tab>(WindowManager::next_id(), std::move(pane));
    tabs_.push_back(std::move(tab));
    active_idx_ = tabs_.size() - 1;
    update_window_title();
    request_repaint();
}

void MainWindow::adopt_tab(std::unique_ptr<Tab> tab, int insert_idx) {
    if (!tab) return;
    if (!tab->is_settings && tab->root) {
        tab->root->for_each_pane([this](Pane& p) {
            rebind_pane_callbacks(p);
            p.buffer.set_cursor_style(config_.cursor_style);
        });
    }
    if (insert_idx < 0 || static_cast<size_t>(insert_idx) >= tabs_.size()) {
        tabs_.push_back(std::move(tab));
        active_idx_ = tabs_.size() - 1;
    } else {
        tabs_.insert(tabs_.begin() + insert_idx, std::move(tab));
        active_idx_ = static_cast<size_t>(insert_idx);
    }
    if (Tab* t = active_tab()) {
        resize_tab_panes(*t);
        if (!t->is_settings && t->root) {
            t->root->for_each_pane([this](Pane& p) {
                drain_pane_rx(p);
            });
        }
    }
    update_window_title();
    request_repaint();
}

void MainWindow::duplicate_active_tab() {
    if (Pane* p = active_pane()) {
        open_tab_for_profile(p->profile);
    }
}

void MainWindow::split_pane_by_id(uint64_t pane_id, SplitAxis axis) {
    Tab* t = active_tab();
    if (!t || t->is_settings || !t->root) return;
    PaneNode* target_node = PaneNode::find_leaf_node(t->root.get(), pane_id);
    if (!target_node || !target_node->pane) return;

    const SshProfile prof = target_node->pane->profile;
    auto clone = create_and_connect_pane(prof, std::max(10, target_node->pane->buffer.cols() / 2),
                                         target_node->pane->buffer.rows());
    const uint64_t new_id = clone->id;
    const DropZone zone = (axis == SplitAxis::Horizontal) ? DropZone::Right : DropZone::Bottom;
    if (PaneNode::split_at(t->root, pane_id, zone, PaneNode::make_leaf(std::move(clone)))) {
        t->active_pane_id = new_id;
        resize_tab_panes(*t);
        update_window_title();
        request_repaint();
    }
}

void MainWindow::split_active_pane(SplitAxis axis) {
    if (Pane* p = active_pane()) {
        split_pane_by_id(p->id, axis);
    }
}

void MainWindow::open_or_focus_settings_tab(SettingsCategory cat) {
    for (size_t i = 0; i < tabs_.size(); ++i) {
        if (tabs_[i]->is_settings && tabs_[i]->settings_view) {
            tabs_[i]->settings_view->set_category(cat);
            select_tab(i);
            return;
        }
    }
    auto tab = std::make_unique<Tab>(WindowManager::next_id(), cat);
    tabs_.push_back(std::move(tab));
    active_idx_ = tabs_.size() - 1;
    update_window_title();
    request_repaint();
}

SettingsCallbacks MainWindow::make_settings_callbacks() {
    SettingsCallbacks cb;
    cb.on_connect_profile = [this](const SshProfile& prof) {
        open_tab_for_profile(prof);
    };
    cb.on_config_changed = [this]() {
        apply_live_config_change();
    };
    cb.on_browse_key_file = [this]() -> std::string {
        wchar_t file[MAX_PATH]{};
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFile = file;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrFilter = L"SSH Private Keys\0*.*\0";
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
        if (GetOpenFileNameW(&ofn)) {
            return wide_to_utf8(file);
        }
        return {};
    };
    cb.on_browse_image_file = [this]() -> std::string {
        wchar_t file[MAX_PATH]{};
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFile = file;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrFilter = L"Image Files (*.png;*.jpg;*.jpeg;*.bmp;*.webp)\0*.png;*.jpg;*.jpeg;*.bmp;*.webp\0All Files\0*.*\0";
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
        if (GetOpenFileNameW(&ofn)) {
            return wide_to_utf8(file);
        }
        return {};
    };
    cb.on_open_config_file = [this]() {
        (void)ConfigManager::save_default(config_);
        const auto p = ConfigManager::config_path();
        ShellExecuteW(hwnd_, L"open", p.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    };
    cb.on_open_config_folder = [this]() {
        ConfigManager::ensure_dirs();
        const auto p = ConfigManager::app_data_dir();
        ShellExecuteW(hwnd_, L"explore", p.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    };
    cb.on_open_url = [this](std::wstring_view url) {
        if (url.starts_with(L"https://")) {
            const std::wstring target(url);
            ShellExecuteW(hwnd_, L"open", target.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
    };
    cb.on_read_clipboard = [this]() -> std::string {
        return clipboard_read_utf8(hwnd_);
    };
    cb.on_copy_clipboard = [this](std::string_view text) {
        (void)clipboard_write_utf8(hwnd_, text);
    };
    cb.on_repaint = [this]() {
        request_repaint();
    };
    cb.on_save_session = [this](const std::string& name, const std::string& overwrite_id) -> bool {
        return save_current_session(name, overwrite_id);
    };
    cb.on_launch_session = [this](const std::string& session_id) {
        if (const SavedSession* s = sessions_.find_by_id(session_id)) {
            SavedSession copy = *s;
            restore_session(copy);
        }
    };
    cb.on_delete_session = [this](const std::string& session_id) {
        if (sessions_.remove(session_id)) {
            (void)sessions_.save();
            request_repaint();
        }
    };
    cb.on_toggle_default_session = [this](const std::string& session_id) {
        sessions_.toggle_default(session_id);
        (void)sessions_.save();
        request_repaint();
    };
    return cb;
}

std::string MainWindow::live_workspace_summary() const {
    SavedSession tmp;
    for (const auto& t : tabs_) {
        if (t->is_settings || !t->root) continue;
        SavedTab st;
        t->root->for_each_pane([&](const Pane& p) {
            SavedTreeNode leaf;
            leaf.is_split = false;
            leaf.pane.profile = p.profile;
            st.nodes.push_back(std::move(leaf));
        });
        if (!st.nodes.empty()) tmp.tabs.push_back(std::move(st));
    }
    if (tmp.tabs.empty()) return {};
    return tmp.summary();
}

bool MainWindow::save_current_session(const std::string& name, const std::string& overwrite_id) {
    SavedSession snap;
    int term_tab_idx = 0;
    snap.active_tab = 0;

    for (size_t ti = 0; ti < tabs_.size(); ++ti) {
        const Tab& tab = *tabs_[ti];
        if (tab.is_settings || !tab.root) continue;

        SavedTab st;
        int leaf_counter = 0;
        std::function<int(const PaneNode*)> serialize = [&](const PaneNode* n) -> int {
            if (!n) return -1;
            const int my_idx = static_cast<int>(st.nodes.size());
            st.nodes.emplace_back();
            if (n->is_leaf()) {
                auto& dst = st.nodes[static_cast<size_t>(my_idx)];
                dst.is_split = false;
                dst.pane.profile = n->pane->profile;
                dst.pane.sftp_open = n->pane->sftp_open;
                if (n->pane->sftp_view) {
                    dst.pane.sftp_path = n->pane->sftp_view->current_path();
                }
                if (n->pane->id == tab.active_pane_id) {
                    st.active_leaf_order = leaf_counter;
                }
                ++leaf_counter;
            } else {
                const int left_i = serialize(n->first.get());
                const int right_i = serialize(n->second.get());
                auto& dst = st.nodes[static_cast<size_t>(my_idx)];
                dst.is_split = true;
                dst.horizontal = (n->axis == SplitAxis::Horizontal);
                dst.ratio = n->ratio;
                dst.first_idx = left_i;
                dst.second_idx = right_i;
            }
            return my_idx;
        };

        (void)serialize(tab.root.get());
        if (!st.nodes.empty()) {
            if (ti == active_idx_) snap.active_tab = term_tab_idx;
            snap.tabs.push_back(std::move(st));
            ++term_tab_idx;
        }
    }

    if (snap.tabs.empty()) return false;

    if (!overwrite_id.empty()) {
        if (const SavedSession* old = sessions_.find_by_id(overwrite_id)) {
            snap.id = old->id;
            snap.name = name.empty() ? old->name : name;
            snap.is_default = old->is_default;
        }
    }
    if (snap.name.empty()) {
        snap.name = "Workspace " + std::to_string(sessions_.all().size() + 1);
    }
    snap.saved_at = SessionStore::current_timestamp();

    sessions_.upsert(std::move(snap));
    (void)sessions_.save();
    request_repaint();
    return true;
}

void MainWindow::restore_session(const SavedSession& sess) {
    if (sess.tabs.empty()) return;

    // If only Settings tab(s) are open, replace cleanly so restored tabs take over the window
    bool has_live_terminal = false;
    for (const auto& t : tabs_) {
        if (!t->is_settings) {
            has_live_terminal = true;
            break;
        }
    }
    if (!has_live_terminal) {
        tabs_.clear();
        active_idx_ = 0;
    }

    const size_t base_tab_idx = tabs_.size();
    int init_cols = config_.cols, init_rows = config_.rows;
    renderer_.compute_grid_size_for_rect(config_, renderer_.viewport_rect_dip(), false, init_cols, init_rows);

    for (const auto& st : sess.tabs) {
        if (st.nodes.empty()) continue;

        int leaf_counter = 0;
        uint64_t focus_pane_id = 0;
        std::function<std::unique_ptr<PaneNode>(int)> rebuild = [&](int idx) -> std::unique_ptr<PaneNode> {
            if (idx < 0 || static_cast<size_t>(idx) >= st.nodes.size()) return nullptr;
            const auto& sn = st.nodes[static_cast<size_t>(idx)];
            if (!sn.is_split) {
                SshProfile prof = sn.pane.profile;
                // Prefer fresh metadata from ProfileStore when matching profile_id exists
                if (prof.kind == ProfileKind::Ssh && !prof.id.empty()) {
                    if (const SshProfile* fresh = profiles_.find_by_id(prof.id)) {
                        prof = *fresh;
                    }
                }
                auto pane = create_and_connect_pane(prof, init_cols, init_rows);
                if (!prof.is_local() && sn.pane.sftp_open) {
                    ensure_sftp_view(*pane);
                    pane->sftp_open = true;
                    pane->sftp_view->set_loading(true);
                    pane->ssh_session.sftp_list_dir(sn.pane.sftp_path.empty() ? "." : sn.pane.sftp_path);
                }
                if (leaf_counter == st.active_leaf_order || focus_pane_id == 0) {
                    focus_pane_id = pane->id;
                }
                ++leaf_counter;
                return PaneNode::make_leaf(std::move(pane));
            }
            auto a = rebuild(sn.first_idx);
            auto b = rebuild(sn.second_idx);
            if (!a) return b;
            if (!b) return a;
            auto split = std::make_unique<PaneNode>();
            split->axis = sn.horizontal ? SplitAxis::Horizontal : SplitAxis::Vertical;
            split->ratio = std::clamp(sn.ratio, 0.15f, 0.85f);
            split->first = std::move(a);
            split->second = std::move(b);
            return split;
        };

        auto tree = rebuild(0);
        if (!tree) continue;
        auto tab = std::make_unique<Tab>(WindowManager::next_id(), std::move(tree), focus_pane_id);
        resize_tab_panes(*tab);
        tabs_.push_back(std::move(tab));
    }

    if (tabs_.size() > base_tab_idx) {
        const size_t target = base_tab_idx + static_cast<size_t>(std::clamp(sess.active_tab, 0, static_cast<int>(tabs_.size() - base_tab_idx) - 1));
        active_idx_ = target;
    }
    update_window_title();
    request_repaint();
}

void MainWindow::apply_live_config_change() {
    (void)ConfigManager::save_default(config_);
    apply_dwm_backdrop();
    renderer_.update_backdrop(config_);
    (void)renderer_.rebuild_fonts(config_);
    renderer_.update_background(config_);
    resize_all_tabs();
    for (auto& t : tabs_) {
        if (!t->is_settings && t->root) {
            t->root->for_each_pane([this](Pane& p) {
                p.buffer.set_cursor_style(config_.cursor_style);
            });
        }
    }
    request_repaint();
}

void MainWindow::close_pane(uint64_t pane_id) {
    Tab* t = active_tab();
    if (!t || t->is_settings || !t->root) return;

    auto extracted = PaneNode::extract_pane(t->root, pane_id);
    if (!extracted) return;
    extracted->owner_hwnd.store(nullptr, std::memory_order_release);
    extracted->disconnect();

    if (!t->root) {
        close_tab(active_idx_);
        return;
    }
    if (t->active_pane_id == pane_id) {
        if (Pane* next = t->root->first_pane()) {
            t->active_pane_id = next->id;
        }
    }
    resize_tab_panes(*t);
    update_window_title();
    request_repaint();
}

void MainWindow::close_tab(size_t index) {
    if (index >= tabs_.size()) return;
    if (!tabs_[index]->is_settings && tabs_[index]->root) {
        tabs_[index]->root->for_each_pane([](Pane& p) {
            p.owner_hwnd.store(nullptr, std::memory_order_release);
            p.disconnect();
        });
    }
    tabs_.erase(tabs_.begin() + static_cast<ptrdiff_t>(index));
    if (tabs_.empty()) {
        active_idx_ = 0;
    } else if (active_idx_ >= tabs_.size()) {
        active_idx_ = tabs_.size() - 1;
    }
    update_window_title();
    request_repaint();
}

void MainWindow::select_tab(size_t index) {
    if (index >= tabs_.size()) return;
    active_idx_ = index;
    update_window_title();
    request_repaint();
}

void MainWindow::collect_active_layout(
    std::vector<PaneNode::LeafLayout>& leaves,
    std::vector<PaneNode::SplitterLayout>& splitters) {
    leaves.clear();
    splitters.clear();
    Tab* t = active_tab();
    if (!t || t->is_settings || !t->root) return;
    RectF vp = renderer_.viewport_rect_dip();
    const RectF sftp_rc = current_sftp_rect();
    if (sftp_rc.width() > 1.0f) {
        vp.right = std::max(vp.left + 120.0f, sftp_rc.left);
    }
    t->root->collect_layout(vp, Renderer::kSplitterThickness, leaves, splitters);
}

void MainWindow::resize_tab_panes(Tab& tab, bool notify_remote) {
    if (tab.is_settings || !tab.root) return;
    RectF vp = renderer_.viewport_rect_dip();
    if (const Pane* ap = tab.active_pane(); ap && !ap->profile.is_local() && ap->sftp_open) {
        const float max_w = std::max(SftpView::kMinWidth, vp.width() - 220.0f);
        const float dw = std::clamp(sftp_drawer_width_, SftpView::kMinWidth, max_w);
        if (vp.width() >= SftpView::kMinWidth + 120.0f) {
            vp.right = std::max(vp.left + 120.0f, vp.right - dw);
        }
    }
    std::vector<PaneNode::LeafLayout> leaves;
    std::vector<PaneNode::SplitterLayout> splitters;
    tab.root->collect_layout(vp, Renderer::kSplitterThickness, leaves, splitters);
    const bool show_hdr = leaves.size() > 1;
    for (const auto& lf : leaves) {
        int cols = 80, rows = 24;
        renderer_.compute_grid_size_for_rect(config_, lf.rect, show_hdr, cols, rows);
        if (lf.pane->buffer.cols() != cols || lf.pane->buffer.rows() != rows) {
            lf.pane->buffer.resize(cols, rows);
        }
        if (notify_remote && (lf.pane->last_sent_cols != cols || lf.pane->last_sent_rows != rows)) {
            lf.pane->resize_session(cols, rows);
        }
    }
}

void MainWindow::resize_all_tabs(bool notify_remote) {
    for (auto& t : tabs_) {
        resize_tab_panes(*t, notify_remote);
    }
}

void MainWindow::focus_adjacent_pane(int dx, int dy) {
    Tab* t = active_tab();
    if (!t || t->is_settings || !t->root) return;
    std::vector<PaneNode::LeafLayout> leaves;
    std::vector<PaneNode::SplitterLayout> splitters;
    collect_active_layout(leaves, splitters);
    if (leaves.size() <= 1) return;

    RectF cur_rc{};
    bool found = false;
    for (const auto& lf : leaves) {
        if (lf.pane->id == t->active_pane_id) {
            cur_rc = lf.rect;
            found = true;
            break;
        }
    }
    if (!found) return;

    const float cx = (cur_rc.left + cur_rc.right) * 0.5f;
    const float cy = (cur_rc.top + cur_rc.bottom) * 0.5f;
    uint64_t best_id = t->active_pane_id;
    float best_score = 1e9f;

    for (const auto& lf : leaves) {
        if (lf.pane->id == t->active_pane_id) continue;
        const float lx = (lf.rect.left + lf.rect.right) * 0.5f;
        const float ly = (lf.rect.top + lf.rect.bottom) * 0.5f;
        const float vx = lx - cx;
        const float vy = ly - cy;
        if (dx < 0 && vx >= -5.0f) continue;
        if (dx > 0 && vx <= 5.0f) continue;
        if (dy < 0 && vy >= -5.0f) continue;
        if (dy > 0 && vy <= 5.0f) continue;
        const float dist = std::hypot(vx, vy);
        if (dist < best_score) {
            best_score = dist;
            best_id = lf.pane->id;
        }
    }
    if (best_id != t->active_pane_id) {
        t->active_pane_id = best_id;
        update_window_title();
        request_repaint();
    }
}

void MainWindow::show_tab_context_menu(size_t tab_idx, float dip_x, float dip_y, POINT screen_pt) {
    if (tab_idx >= tabs_.size()) return;
    ContextMenu m;
    m.open = true;
    m.anchor_x = dip_x;
    m.anchor_y = std::max(dip_y, Renderer::kTabBarHeight - 2.0f);
    m.width = 278.0f;
    m.target_tab_idx = tab_idx;
    m.screen_pt = screen_pt;

    const bool is_session = !tabs_[tab_idx]->is_settings;
    if (is_session) {
        m.items.push_back({IDM_TAB_DUPLICATE, L"Duplicate Tab (New Session)", L"Ctrl+Shift+D", false, false, true});
        m.items.push_back({IDM_TAB_SPLIT_RIGHT, L"Split Right (Clone Session)", L"Ctrl+Shift+E", false, false, true});
        m.items.push_back({IDM_TAB_SPLIT_DOWN, L"Split Down (Clone Session)", L"Ctrl+Shift+O", false, false, true});
        m.items.push_back({0, {}, {}, true, false, false});
        m.items.push_back({IDM_TAB_DUP_NEW_WIN, L"Duplicate in New Window", {}, false, false, true});
    }
    if (tabs_.size() > 1) {
        m.items.push_back({IDM_TAB_MOVE_NEW_WIN, L"Move Tab to New Window", {}, false, false, true});
    }
    if (!m.items.empty()) {
        m.items.push_back({0, {}, {}, true, false, false});
    }
    m.items.push_back({IDM_TAB_CLOSE, L"Close Tab", L"Ctrl+Shift+W", false, true, true});

    context_menu_ = std::move(m);
    request_repaint();
}

void MainWindow::show_new_tab_context_menu(float dip_x, float dip_y, POINT screen_pt) {
    ContextMenu m;
    m.open = true;
    m.anchor_x = dip_x;
    m.anchor_y = std::max(dip_y, Renderer::kTabBarHeight - 2.0f);
    m.width = 232.0f;
    m.target_tab_idx = active_idx_;
    m.screen_pt = screen_pt;

    const ShellInfo ps = ConPtySession::detect_powershell();
    m.items.push_back({IDM_NEW_POWERSHELL, utf8_to_wide(ps.display_name), {}, false, false, true});
    m.items.push_back({IDM_NEW_CMD, L"Command Prompt (cmd.exe)", {}, false, false, true});
    m.items.push_back({0, {}, {}, true, false, false});
    m.items.push_back({IDM_NEW_SSH_PROFILES, L"SSH Profiles...", L"Ctrl+Shift+P", false, false, true});

    context_menu_ = std::move(m);
    request_repaint();
}

void MainWindow::show_sftp_context_menu(
    uint64_t pane_id,
    const SftpContextTarget& target,
    float dip_x,
    float dip_y) {
    sftp_ctx_pane_id_ = pane_id;
    sftp_ctx_target_ = target;

    ContextMenu m;
    m.open = true;
    m.anchor_x = dip_x;
    m.anchor_y = dip_y;
    m.width = 236.0f;
    m.target_tab_idx = active_idx_;

    if (target.navigable) {
        m.items.push_back({IDM_SFTP_OPEN, L"Open Folder", {}, false, false, true});
        m.items.push_back({0, {}, {}, true, false, false});
        m.items.push_back({IDM_SFTP_DOWNLOAD_DIR, L"Download Folder...", {}, false, false, true});
        m.items.push_back({IDM_SFTP_DOWNLOAD_TAR, L"Download as .tar Archive...", {}, false, false, true});
        m.items.push_back({0, {}, {}, true, false, false});
        m.items.push_back({IDM_SFTP_RENAME, L"Rename", {}, false, false, true});
        m.items.push_back({IDM_SFTP_DELETE, L"Delete Folder", {}, false, true, true});
    } else {
        m.items.push_back({IDM_SFTP_DOWNLOAD, L"Download File...", {}, false, false, true});
        m.items.push_back({0, {}, {}, true, false, false});
        m.items.push_back({IDM_SFTP_RENAME, L"Rename", {}, false, false, true});
        m.items.push_back({IDM_SFTP_DELETE, L"Delete File", {}, false, true, true});
    }

    context_menu_ = std::move(m);
    request_repaint();
}

void MainWindow::execute_context_menu_command(UINT cmd) {
    const size_t tab_idx = context_menu_.target_tab_idx;
    const POINT screen_pt = context_menu_.screen_pt;
    context_menu_.open = false;
    context_menu_.items.clear();
    context_menu_.hover_index = -1;
    request_repaint();

    if (cmd >= IDM_SFTP_OPEN && cmd <= IDM_SFTP_DELETE) {
        Pane* p = find_pane_by_id(sftp_ctx_pane_id_);
        if (!p || !p->sftp_view) return;
        const SftpContextTarget tgt = sftp_ctx_target_;
        switch (cmd) {
        case IDM_SFTP_OPEN:
            p->sftp_view->set_loading(true);
            p->ssh_session.sftp_list_dir(tgt.remote_path);
            break;
        case IDM_SFTP_DOWNLOAD: {
            const std::string safe_name = ssh::sftp_sanitize_windows_filename(tgt.name);
            const std::wstring wname = utf8_to_wide(safe_name);
            wchar_t file_buf[4096]{};
            const size_t copy_n = std::min<size_t>(wname.size(), std::size(file_buf) - 1);
            std::copy_n(wname.data(), copy_n, file_buf);

            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd_;
            ofn.lpstrFile = file_buf;
            ofn.nMaxFile = static_cast<DWORD>(std::size(file_buf));
            ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
            ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
            if (GetSaveFileNameW(&ofn)) {
                p->ssh_session.sftp_download(tgt.remote_path, file_buf);
            }
            break;
        }
        case IDM_SFTP_DOWNLOAD_DIR: {
            if (auto base_dir = pick_local_folder(hwnd_, L"Choose destination folder for download")) {
                const std::string safe_dir = ssh::sftp_sanitize_windows_filename(tgt.name);
                const std::filesystem::path dest = std::filesystem::path(*base_dir) / utf8_to_wide(safe_dir);
                p->ssh_session.sftp_download_dir(tgt.remote_path, dest.wstring());
            }
            break;
        }
        case IDM_SFTP_DOWNLOAD_TAR: {
            const std::string safe_name = ssh::sftp_sanitize_windows_filename(tgt.name) + ".tar";
            const std::wstring wname = utf8_to_wide(safe_name);
            wchar_t file_buf[4096]{};
            const size_t copy_n = std::min<size_t>(wname.size(), std::size(file_buf) - 1);
            std::copy_n(wname.data(), copy_n, file_buf);

            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd_;
            ofn.lpstrFile = file_buf;
            ofn.nMaxFile = static_cast<DWORD>(std::size(file_buf));
            ofn.lpstrFilter = L"TAR Archive (*.tar)\0*.tar\0All Files (*.*)\0*.*\0";
            ofn.lpstrDefExt = L"tar";
            ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
            if (GetSaveFileNameW(&ofn)) {
                p->ssh_session.sftp_download_dir_as_tar(tgt.remote_path, tgt.name, file_buf);
            }
            break;
        }
        case IDM_SFTP_RENAME:
            p->sftp_view->start_rename_prompt(tgt.name, tgt.is_dir);
            request_repaint();
            break;
        case IDM_SFTP_DELETE:
            p->sftp_view->start_delete_prompt(tgt.name, tgt.is_dir);
            request_repaint();
            break;
        default:
            break;
        }
        return;
    }

    if (cmd == IDM_NEW_POWERSHELL) {
        open_tab_for_profile(SshProfile::make_powershell());
        return;
    }
    if (cmd == IDM_NEW_CMD) {
        open_tab_for_profile(SshProfile::make_cmd());
        return;
    }
    if (cmd == IDM_NEW_SSH_PROFILES) {
        open_or_focus_settings_tab(SettingsCategory::Profiles);
        return;
    }

    if (cmd == 0 || tab_idx >= tabs_.size()) return;
    if (cmd != IDM_TAB_CLOSE && cmd != IDM_TAB_MOVE_NEW_WIN) {
        select_tab(tab_idx);
    }

    switch (cmd) {
    case IDM_TAB_DUPLICATE:
        duplicate_active_tab();
        break;
    case IDM_TAB_SPLIT_RIGHT:
        split_active_pane(SplitAxis::Horizontal);
        break;
    case IDM_TAB_SPLIT_DOWN:
        split_active_pane(SplitAxis::Vertical);
        break;
    case IDM_TAB_DUP_NEW_WIN:
        if (Pane* p = active_pane()) {
            POINT pt{screen_pt.x + 30, screen_pt.y + 30};
            WindowManager::instance().create_window(hinst_, SW_SHOW, p->profile, pt);
        }
        break;
    case IDM_TAB_MOVE_NEW_WIN:
        if (tabs_.size() > 1) {
            auto moving = std::move(tabs_[tab_idx]);
            tabs_.erase(tabs_.begin() + static_cast<ptrdiff_t>(tab_idx));
            if (tab_idx < active_idx_) --active_idx_;
            if (active_idx_ >= tabs_.size()) active_idx_ = tabs_.size() - 1;
            POINT pt{screen_pt.x + 30, screen_pt.y + 30};
            WindowManager::instance().create_window_with_tab(hinst_, std::move(moving), pt);
            update_window_title();
            request_repaint();
        }
        break;
    case IDM_TAB_CLOSE:
        close_tab(tab_idx);
        break;
    default:
        break;
    }
}

void MainWindow::drain_pane_rx(Pane& pane) {
    pane.rx_notify_pending.store(false, std::memory_order_release);
    std::array<uint8_t, 32768> tmp{};
    size_t total = 0;
    while (true) {
        const size_t n = pane.drain_rx(tmp);
        if (n == 0) break;
        pane.parser.feed(std::string_view(reinterpret_cast<const char*>(tmp.data()), n));
        total += n;
        if (total >= 262144) {
            bool expected = false;
            if (pane.rx_notify_pending.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
                PostMessageW(hwnd_, WM_ZT_DATA_READY, static_cast<WPARAM>(pane.id), 0);
            }
            break;
        }
    }
    if (total > 0) {
        request_repaint();
    }
}

void MainWindow::reload_config() {
    config_ = ConfigManager::load_default();
    apply_dwm_backdrop();
    renderer_.update_backdrop(config_);
    (void)renderer_.rebuild_fonts(config_);
    renderer_.update_background(config_);
    resize_all_tabs();
    for (auto& t : tabs_) {
        if (!t->is_settings && t->root) {
            t->root->for_each_pane([this](Pane& p) {
                p.buffer.set_cursor_style(config_.cursor_style);
            });
        }
    }
    request_repaint();
}

void MainWindow::perform_action(int action_id) {
    const auto act = static_cast<Action>(action_id);
    switch (act) {
    case Action::Copy:
        if (Pane* p = active_pane()) {
            const std::string sel = p->buffer.selected_text();
            if (!sel.empty()) {
                (void)clipboard_write_utf8(hwnd_, sel);
                p->buffer.clear_selection();
                request_repaint();
            }
        }
        break;
    case Action::Paste:
        if (Pane* p = active_pane()) {
            std::string clip = clipboard_read_utf8(hwnd_);
            if (!clip.empty()) {
                if (config_.scroll_on_paste) {
                    p->buffer.reset_viewport_scroll();
                }
                p->buffer.clear_selection();
                std::string norm;
                norm.reserve(clip.size());
                for (size_t i = 0; i < clip.size(); ++i) {
                    if (clip[i] == '\r' && i + 1 < clip.size() && clip[i + 1] == '\n') {
                        norm.push_back('\r');
                        ++i;
                    } else if (clip[i] == '\n') {
                        norm.push_back('\r');
                    } else {
                        norm.push_back(clip[i]);
                    }
                }
                if (p->buffer.modes().bracketed_paste) {
                    if (!p->buffer.modes().alt_screen) {
                        p->paste_highlight_pending = true;
                        p->paste_start_abs_line = p->buffer.cursor_abs_line();
                    }
                    p->send("\x1b[200~" + norm + "\x1b[201~");
                } else {
                    p->send(norm);
                }
                cursor_blink_on_ = true;
                request_repaint();
            }
        }
        break;
    case Action::NewProfileDialog:
        open_or_focus_settings_tab(SettingsCategory::Profiles);
        break;
    case Action::OpenSettings:
        open_or_focus_settings_tab(SettingsCategory::Appearance);
        break;
    case Action::DuplicateTab:
        duplicate_active_tab();
        break;
    case Action::SplitRight:
        split_active_pane(SplitAxis::Horizontal);
        break;
    case Action::SplitDown:
        split_active_pane(SplitAxis::Vertical);
        break;
    case Action::NewWindow: {
        RECT rc{};
        GetWindowRect(hwnd_, &rc);
        POINT pt{rc.left + 130, rc.top + 50};
        WindowManager::instance().create_window(hinst_, SW_SHOW, std::nullopt, pt);
        break;
    }
    case Action::CloseTab:
        if (Tab* t = active_tab()) {
            if (!t->is_settings && t->pane_count() > 1) {
                if (Pane* p = t->active_pane()) close_pane(p->id);
            } else {
                close_tab(active_idx_);
            }
        }
        break;
    case Action::NextTab:
        if (tabs_.size() > 1) select_tab((active_idx_ + 1) % tabs_.size());
        break;
    case Action::PrevTab:
        if (tabs_.size() > 1) select_tab((active_idx_ + tabs_.size() - 1) % tabs_.size());
        break;
    case Action::ReloadConfig:
        reload_config();
        break;
    case Action::FontIncrease:
        config_.font_size = std::clamp(config_.font_size + 1.0f, 6.0f, 48.0f);
        apply_live_config_change();
        break;
    case Action::FontDecrease:
        config_.font_size = std::clamp(config_.font_size - 1.0f, 6.0f, 48.0f);
        apply_live_config_change();
        break;
    case Action::FontReset:
        config_.font_size = 11.5f;
        apply_live_config_change();
        break;
    default:
        break;
    }
}

void MainWindow::set_drag_overlay(DragOverlay overlay) {
    drag_overlay_ = std::move(overlay);
    request_repaint();
}

void MainWindow::clear_drag_overlay() {
    if (drag_overlay_.active) {
        drag_overlay_ = DragOverlay{};
        request_repaint();
    }
}

void MainWindow::update_drop_preview(
    POINT screen_pt,
    const std::string& drag_label,
    uint64_t ignore_pane_id,
    bool allow_split) {
    POINT cli = screen_pt;
    ScreenToClient(hwnd_, &cli);
    const float dx = renderer_.px_to_dip(cli.x);
    const float dy = renderer_.px_to_dip(cli.y);

    DragOverlay ov;
    ov.active = true;
    ov.label = drag_label;
    ov.cursor_x = dx;
    ov.cursor_y = dy;

    if (dy <= Renderer::kTabBarHeight + 6.0f) {
        ov.tab_insert_idx = renderer_.tab_insert_index_at(dx, tabs_.size(), current_top_actions());
    } else if (allow_split) {
        std::vector<PaneNode::LeafLayout> leaves;
        std::vector<PaneNode::SplitterLayout> splitters;
        collect_active_layout(leaves, splitters);
        for (const auto& lf : leaves) {
            if (lf.pane->id == ignore_pane_id) continue;
            if (lf.rect.contains(dx, dy)) {
                const DropZone z = compute_drop_zone(lf.rect, dx, dy);
                if (z != DropZone::None) {
                    ov.has_drop_rect = true;
                    ov.drop_rect = drop_zone_preview_rect(lf.rect, z);
                    ov.drop_hint = drop_zone_label(z);
                }
                break;
            }
        }
    }
    set_drag_overlay(std::move(ov));
}

bool MainWindow::accept_dropped_tab(std::unique_ptr<Tab> tab, POINT screen_pt, bool allow_split) {
    if (!tab) return false;
    POINT cli = screen_pt;
    ScreenToClient(hwnd_, &cli);
    const float dx = renderer_.px_to_dip(cli.x);
    const float dy = renderer_.px_to_dip(cli.y);

    // Drop into viewport -> merge/split into active SSH tab!
    if (allow_split && dy > Renderer::kTabBarHeight + 6.0f && !tab->is_settings && tab->root) {
        Tab* dst = active_tab();
        if (dst && !dst->is_settings && dst->root) {
            std::vector<PaneNode::LeafLayout> leaves;
            std::vector<PaneNode::SplitterLayout> splitters;
            collect_active_layout(leaves, splitters);
            for (const auto& lf : leaves) {
                if (lf.rect.contains(dx, dy)) {
                    DropZone z = compute_drop_zone(lf.rect, dx, dy);
                    if (z == DropZone::Center || z == DropZone::None) z = DropZone::Right;
                    const uint64_t focus_id = tab->active_pane_id;
                    tab->root->for_each_pane([this](Pane& p) {
                        rebind_pane_callbacks(p);
                        p.buffer.set_cursor_style(config_.cursor_style);
                    });
                    if (PaneNode::split_at(dst->root, lf.pane->id, z, std::move(tab->root))) {
                        dst->active_pane_id = focus_id;
                        resize_tab_panes(*dst);
                        update_window_title();
                        request_repaint();
                        return true;
                    }
                }
            }
        }
    }

    const int ins = renderer_.tab_insert_index_at(dx, tabs_.size(), current_top_actions());
    adopt_tab(std::move(tab), ins);
    return true;
}

bool MainWindow::accept_dropped_pane(std::unique_ptr<Pane> pane, POINT screen_pt) {
    if (!pane) return false;
    POINT cli = screen_pt;
    ScreenToClient(hwnd_, &cli);
    const float dx = renderer_.px_to_dip(cli.x);
    const float dy = renderer_.px_to_dip(cli.y);

    // Dropped onto tab bar -> promote pane into its own Tab
    if (dy <= Renderer::kTabBarHeight + 6.0f) {
        auto new_tab = std::make_unique<Tab>(WindowManager::next_id(), std::move(pane));
        const int ins = renderer_.tab_insert_index_at(dx, tabs_.size(), current_top_actions());
        adopt_tab(std::move(new_tab), ins);
        return true;
    }

    // Dropped onto active SSH tab viewport -> split into target pane
    Tab* dst = active_tab();
    if (dst && !dst->is_settings && dst->root) {
        std::vector<PaneNode::LeafLayout> leaves;
        std::vector<PaneNode::SplitterLayout> splitters;
        collect_active_layout(leaves, splitters);
        for (const auto& lf : leaves) {
            if (lf.rect.contains(dx, dy)) {
                DropZone z = compute_drop_zone(lf.rect, dx, dy);
                if (z == DropZone::Center || z == DropZone::None) z = DropZone::Right;
                rebind_pane_callbacks(*pane);
                pane->buffer.set_cursor_style(config_.cursor_style);
                const uint64_t new_id = pane->id;
                if (PaneNode::split_at(dst->root, lf.pane->id, z, PaneNode::make_leaf(std::move(pane)))) {
                    dst->active_pane_id = new_id;
                    resize_tab_panes(*dst);
                    update_window_title();
                    request_repaint();
                    return true;
                }
            }
        }
    }

    auto new_tab = std::make_unique<Tab>(WindowManager::next_id(), std::move(pane));
    adopt_tab(std::move(new_tab));
    return true;
}

LRESULT CALLBACK MainWindow::wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    MainWindow* self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
        self = static_cast<MainWindow*>(cs->lpCreateParams);
        self->hwnd_ = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (self) {
        return self->handle_message(msg, wp, lp);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

LRESULT MainWindow::handle_message(UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_NCCALCSIZE: {
        if (wp == TRUE) {
            auto* ncp = reinterpret_cast<NCCALCSIZE_PARAMS*>(lp);
            const LONG orig_top = ncp->rgrc[0].top;
            const LRESULT res = DefWindowProcW(hwnd_, msg, wp, lp);
            if (res != 0) return res;
            if (IsZoomed(hwnd_)) {
                const UINT dpi = GetDpiForWindow(hwnd_);
                const int fy = GetSystemMetricsForDpi(SM_CYFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
                ncp->rgrc[0].top = orig_top + fy;
            } else {
                ncp->rgrc[0].top = orig_top;
            }
            return 0;
        }
        return DefWindowProcW(hwnd_, msg, wp, lp);
    }

    case WM_NCHITTEST: {
        const LRESULT def = DefWindowProcW(hwnd_, msg, wp, lp);
        if (def != HTCLIENT) return def;

        POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
        ScreenToClient(hwnd_, &pt);

        // Top resize strip when not maximized (left/right/bottom are handled natively by DefWindowProcW)
        if (!IsZoomed(hwnd_)) {
            const float scale = renderer_.dpi() / 96.0f;
            const int top_border = std::max(4, static_cast<int>(std::lround(5.0f * scale)));
            const int corner = std::max(8, static_cast<int>(std::lround(10.0f * scale)));
            if (pt.y >= 0 && pt.y < top_border) {
                RECT crc{};
                GetClientRect(hwnd_, &crc);
                if (pt.x < corner) return HTTOPLEFT;
                if (pt.x >= crc.right - corner) return HTTOPRIGHT;
                return HTTOP;
            }
        }

        // Empty space in the integrated tab bar acts as native window caption (drag, Aero Snap, dblclick max, sysmenu)
        if (renderer_.px_to_dip(pt.y) < Renderer::kTabBarHeight) {
            const TabHitResult hit = renderer_.hit_test_tab_bar(pt.x, pt.y, tabs_.size(), current_top_actions());
            if (hit.kind == TabHitKind::None) {
                return HTCAPTION;
            }
        }
        return HTCLIENT;
    }

    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        mmi->ptMinTrackSize.x = 520;
        mmi->ptMinTrackSize.y = 320;
        return 0;
    }

    case WM_ACTIVATE:
        focused_ = (LOWORD(wp) != WA_INACTIVE);
        if (!focused_ && context_menu_.open) {
            context_menu_.open = false;
            context_menu_.items.clear();
        }
        request_repaint();
        return DefWindowProcW(hwnd_, msg, wp, lp);

    case WM_CAPTURECHANGED:
        if (caption_pressed_ != TabHitKind::None) {
            caption_pressed_ = TabHitKind::None;
            request_repaint();
        }
        if (drag_kind_ == DragKind::Splitter || drag_kind_ == DragKind::SftpResize) {
            drag_kind_ = DragKind::None;
            drag_started_ = false;
            drag_splitter_node_ = nullptr;
            if (Tab* t = active_tab()) resize_tab_panes(*t, true);
            request_repaint();
        }
        if (SftpView* sftp = active_sftp_view(); sftp && sftp->is_dragging_col()) {
            sftp->on_mouse_up();
            request_repaint();
        }
        return 0;

    case WM_ENTERSIZEMOVE:
        in_size_move_ = true;
        return 0;

    case WM_EXITSIZEMOVE:
        in_size_move_ = false;
        resize_all_tabs(true);
        request_repaint();
        return 0;

    case WM_SIZE:
        if (wp != SIZE_MINIMIZED) {
            renderer_.resize(LOWORD(lp), HIWORD(lp));
            resize_all_tabs(!in_size_move_);
            RedrawWindow(hwnd_, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW);
        }
        return 0;

    case WM_DPICHANGED: {
        const float new_dpi = static_cast<float>(HIWORD(wp));
        renderer_.set_dpi(new_dpi);
        const auto* suggested = reinterpret_cast<const RECT*>(lp);
        SetWindowPos(hwnd_, nullptr,
                     suggested->left, suggested->top,
                     suggested->right - suggested->left, suggested->bottom - suggested->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        resize_all_tabs();
        request_repaint();
        return 0;
    }

    case WM_SETCURSOR: {
        if (LOWORD(lp) == HTCLIENT) {
            POINT pt{};
            GetCursorPos(&pt);
            ScreenToClient(hwnd_, &pt);
            const float dx = renderer_.px_to_dip(pt.x);
            const float dy = renderer_.px_to_dip(pt.y);

            if (context_menu_.open && renderer_.context_menu_bounds(context_menu_).contains(dx, dy)) {
                SetCursor(LoadCursorW(nullptr, IDC_ARROW));
                return TRUE;
            }
            if (drag_kind_ == DragKind::SftpResize) {
                SetCursor(LoadCursorW(nullptr, IDC_SIZEWE));
                return TRUE;
            }
            if (drag_kind_ == DragKind::Splitter && drag_splitter_node_) {
                SetCursor(LoadCursorW(nullptr, drag_splitter_node_->axis == SplitAxis::Horizontal ? IDC_SIZEWE : IDC_SIZENS));
                return TRUE;
            }
            if (drag_kind_ == DragKind::Tab || drag_kind_ == DragKind::Pane) {
                SetCursor(LoadCursorW(nullptr, drag_started_ ? IDC_SIZEALL : IDC_ARROW));
                return TRUE;
            }

            const Tab* act = active_tab();
            if (act && !act->is_settings && dy >= Renderer::kTabBarHeight) {
                const RectF sftp_rc = current_sftp_rect();
                if (sftp_rc.width() > 1.0f) {
                    SftpView* sftp = active_sftp_view();
                    if (std::abs(dx - sftp_rc.left) <= 4.0f ||
                        (sftp && (sftp->is_dragging_col() || sftp->is_over_col_divider(dx, dy)))) {
                        SetCursor(LoadCursorW(nullptr, IDC_SIZEWE));
                        return TRUE;
                    }
                    if (sftp_rc.contains(dx, dy)) {
                        SetCursor(LoadCursorW(nullptr, IDC_ARROW));
                        return TRUE;
                    }
                }
                std::vector<PaneNode::LeafLayout> leaves;
                std::vector<PaneNode::SplitterLayout> splitters;
                collect_active_layout(leaves, splitters);
                for (const auto& sp : splitters) {
                    const RectF hit{sp.rect.left - 2, sp.rect.top - 2, sp.rect.right + 2, sp.rect.bottom + 2};
                    if (hit.contains(dx, dy)) {
                        SetCursor(LoadCursorW(nullptr, sp.axis == SplitAxis::Horizontal ? IDC_SIZEWE : IDC_SIZENS));
                        return TRUE;
                    }
                }
                if (leaves.size() > 1) {
                    for (const auto& lf : leaves) {
                        if (renderer_.hit_test_pane_header(lf.rect, dx, dy) != PaneHeaderHit::None) {
                            SetCursor(LoadCursorW(nullptr, IDC_ARROW));
                            return TRUE;
                        }
                    }
                }
                const bool show_hdr_cur = leaves.size() > 1;
                if (drag_kind_ == DragKind::Scrollbar) {
                    SetCursor(LoadCursorW(nullptr, IDC_ARROW));
                    return TRUE;
                }
                for (const auto& lf : leaves) {
                    const PaneScrollbarMetrics sb = Renderer::compute_pane_scrollbar(lf.rect, show_hdr_cur, lf.pane->buffer);
                    if (sb.visible && sb.track.contains(dx, dy)) {
                        SetCursor(LoadCursorW(nullptr, IDC_ARROW));
                        return TRUE;
                    }
                }
                SetCursor(LoadCursorW(nullptr, IDC_IBEAM));
                return TRUE;
            }
            SetCursor(LoadCursorW(nullptr, IDC_ARROW));
            return TRUE;
        }
        return DefWindowProcW(hwnd_, msg, wp, lp);
    }

    case WM_PAINT: {
        PAINTSTRUCT ps{};
        BeginPaint(hwnd_, &ps);

        std::vector<TabVisual> visuals;
        visuals.reserve(tabs_.size());
        for (size_t i = 0; i < tabs_.size(); ++i) {
            TabVisual v;
            const auto& t = *tabs_[i];
            v.is_settings = t.is_settings;
            v.active = (i == active_idx_);
            v.pane_count = static_cast<int>(t.pane_count());
            if (t.is_settings) {
                v.title = "Settings";
            } else if (Pane* ap = const_cast<Tab&>(t).active_pane()) {
                v.title = ap->display_title();
                v.state = ap->state;
                if (!ap->profile.color_tag.empty()) {
                    v.has_accent = Color::from_hex(ap->profile.color_tag, v.accent);
                }
            }
            visuals.push_back(std::move(v));
        }

        std::vector<PaneRenderItem> pane_items;
        std::vector<SplitterRenderItem> splitter_items;
        Tab* act = active_tab();

        if (act && !act->is_settings && act->root) {
            std::vector<PaneNode::LeafLayout> leaves;
            std::vector<PaneNode::SplitterLayout> splitters;
            collect_active_layout(leaves, splitters);
            const bool show_hdr = leaves.size() > 1;
            pane_items.reserve(leaves.size());
            for (const auto& lf : leaves) {
                PaneRenderItem item;
                item.id = lf.pane->id;
                item.rect = lf.rect;
                item.buffer = &lf.pane->buffer;
                item.state = lf.pane->state;
                item.status_message = lf.pane->status_msg;
                item.title = lf.pane->display_title();
                item.active = (lf.pane->id == act->active_pane_id);
                item.show_header = show_hdr;
                item.header_hover = (lf.pane->id == hover_pane_hdr_id_)
                    ? static_cast<uint8_t>(hover_pane_hdr_hit_)
                    : 0;
                item.scrollbar_hovered = (lf.pane->id == hover_scrollbar_pane_id_);
                item.scrollbar_dragging = (drag_kind_ == DragKind::Scrollbar && lf.pane->id == drag_scrollbar_pane_id_);
                pane_items.push_back(std::move(item));
            }
            splitter_items.reserve(splitters.size());
            for (const auto& sp : splitters) {
                const bool hl = (sp.node == hover_splitter_node_ ||
                                 (drag_kind_ == DragKind::Splitter && sp.node == drag_splitter_node_));
                splitter_items.push_back({sp.rect, hl});
            }
        }

        const std::string ws_summary = (act && act->is_settings) ? live_workspace_summary() : std::string{};
        renderer_.render(
            config_,
            visuals,
            pane_items,
            splitter_items,
            (act && act->is_settings) ? act->settings_view.get() : nullptr,
            &profiles_,
            &sessions_,
            ws_summary,
            active_sftp_view(),
            current_sftp_rect(),
            drag_overlay_,
            context_menu_,
            hover_tab_hit_,
            caption_pressed_,
            current_top_actions(),
            cursor_blink_on_,
            focused_,
            IsZoomed(hwnd_) != FALSE);

        EndPaint(hwnd_, &ps);

        // Drive smooth 30fps fade-out animation timer only while an SFTP or Settings toast is fading
        const bool need_anim =
            (active_sftp_view() && active_sftp_view()->needs_animation_tick()) ||
            (act && act->is_settings && act->settings_view && act->settings_view->needs_animation_tick());
        if (need_anim && !ui_anim_timer_active_) {
            SetTimer(hwnd_, kTimerSftpAnim, 33, nullptr);
            ui_anim_timer_active_ = true;
        } else if (!need_anim && ui_anim_timer_active_) {
            KillTimer(hwnd_, kTimerSftpAnim);
            ui_anim_timer_active_ = false;
        }
        return 0;
    }

    case WM_ERASEBKGND:
        return 1;

    case WM_TIMER:
        if (wp == kTimerBlink && focused_) {
            const Tab* act = active_tab();
            SftpView* sftp = active_sftp_view();
            if ((act && act->is_settings) || (sftp && sftp->has_text_focus()) || config_.cursor_blink) {
                cursor_blink_on_ = !cursor_blink_on_;
                request_repaint();
            }
        } else if (wp == kTimerSftpAnim) {
            const Tab* act = active_tab();
            SftpView* sftp = active_sftp_view();
            const bool need_anim =
                (sftp && sftp->needs_animation_tick()) ||
                (act && act->is_settings && act->settings_view && act->settings_view->needs_animation_tick());
            if (need_anim) {
                request_repaint();
            } else {
                KillTimer(hwnd_, kTimerSftpAnim);
                ui_anim_timer_active_ = false;
            }
        }
        return 0;

    case WM_SETFOCUS:
        focused_ = true;
        cursor_blink_on_ = true;
        if (Pane* p = active_pane(); p && p->buffer.modes().focus_reporting) {
            p->send("\x1b[I");
        }
        request_repaint();
        return 0;

    case WM_KILLFOCUS:
        focused_ = false;
        if (Pane* p = active_pane(); p && p->buffer.modes().focus_reporting) {
            p->send("\x1b[O");
        }
        request_repaint();
        return 0;

    case WM_ZT_DATA_READY:
        if (Pane* p = find_pane_by_id(static_cast<uint64_t>(wp))) {
            drain_pane_rx(*p);
        }
        return 0;

    case WM_ZT_STATE_CHANGED: {
        std::unique_ptr<StateUpdateMsg> upd(reinterpret_cast<StateUpdateMsg*>(lp));
        if (upd) {
            if (Pane* p = find_pane_by_id(upd->pane_id)) {
                p->state = upd->state;
                p->status_msg = std::move(upd->message);
                update_window_title();
                request_repaint();
            }
        }
        return 0;
    }

    case WM_ZT_VERIFY_HOST_KEY: {
        auto* req = reinterpret_cast<HostKeyPromptReq*>(lp);
        if (req && req->info && !closing_.load(std::memory_order_acquire)) {
            req->trusted = show_host_key_dialog(hwnd_, *req->info, config_.colors);
        }
        return 0;
    }

    case WM_ZT_SECRET_PROMPT: {
        auto* req = reinterpret_cast<SecretPromptReq*>(lp);
        if (req && !closing_.load(std::memory_order_acquire)) {
            req->result = show_secret_prompt(hwnd_, req->title, req->message, req->allow_remember, req->remember, config_.colors);
        }
        return 0;
    }

    case WM_ZT_SFTP_EVENT: {
        std::unique_ptr<SftpEventMsg> ev_msg(reinterpret_cast<SftpEventMsg*>(lp));
        if (ev_msg && !closing_.load(std::memory_order_acquire)) {
            if (Pane* p = find_pane_by_id(ev_msg->pane_id)) {
                ensure_sftp_view(*p);
                p->sftp_view->apply_event(ev_msg->ev);
                if (p->sftp_view->needs_animation_tick()) {
                    SetTimer(hwnd_, kTimerSftpAnim, 33, nullptr);
                }
                request_repaint();
            }
        }
        return 0;
    }

    case WM_DROPFILES: {
        HDROP hdrop = reinterpret_cast<HDROP>(wp);
        Pane* p = active_pane();
        if (p && !p->profile.is_local() && p->sftp_open && p->sftp_view && p->state == SessionState::Connected) {
            const UINT count = DragQueryFileW(hdrop, 0xFFFFFFFFu, nullptr, 0);
            const std::string target_dir = p->sftp_view->current_path();
            for (UINT i = 0; i < count; ++i) {
                const UINT len = DragQueryFileW(hdrop, i, nullptr, 0);
                if (len == 0 || len > 32767) continue;
                std::wstring path(len + 1, L'\0');
                DragQueryFileW(hdrop, i, path.data(), len + 1);
                path.resize(len);
                const DWORD attrs = GetFileAttributesW(path.c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
                const std::filesystem::path fp(path);
                const std::string fname = wide_to_utf8(fp.filename().wstring());
                if (ssh::sftp_is_safe_entry_name(fname)) {
                    p->ssh_session.sftp_upload(path, ssh::sftp_join_remote_path(target_dir, fname));
                }
            }
            request_repaint();
        }
        DragFinish(hdrop);
        return 0;
    }

    case WM_KEYDOWN:
    case WM_SYSKEYDOWN: {
        const UINT vk = static_cast<UINT>(wp);
        if (context_menu_.open) {
            if (vk == VK_ESCAPE) {
                context_menu_.open = false;
                context_menu_.items.clear();
                request_repaint();
                return 0;
            }
            if (vk == VK_DOWN || vk == VK_UP) {
                const int n = static_cast<int>(context_menu_.items.size());
                int idx = context_menu_.hover_index;
                for (int step = 0; step < n; ++step) {
                    idx = (idx + (vk == VK_DOWN ? 1 : (n - 1)) + n) % n;
                    if (!context_menu_.items[static_cast<size_t>(idx)].separator &&
                        context_menu_.items[static_cast<size_t>(idx)].enabled) {
                        context_menu_.hover_index = idx;
                        request_repaint();
                        break;
                    }
                }
                return 0;
            }
            if (vk == VK_RETURN && context_menu_.hover_index >= 0 &&
                static_cast<size_t>(context_menu_.hover_index) < context_menu_.items.size()) {
                execute_context_menu_command(context_menu_.items[static_cast<size_t>(context_menu_.hover_index)].command_id);
                return 0;
            }
        }
        const bool ctrl = key_down(VK_CONTROL);
        const bool shift = key_down(VK_SHIFT);
        const bool alt = key_down(VK_MENU);

        // When recording a new keybind in Settings -> Hotkeys, intercept ALL chords BEFORE global hotkeys!
        if (Tab* t = active_tab(); t && t->is_settings && t->settings_view && t->settings_view->is_recording_hotkey()) {
            if (t->settings_view->on_keydown(vk, ctrl, shift, alt, config_, profiles_, make_settings_callbacks())) {
                cursor_blink_on_ = true;
                request_repaint();
            }
            return 0;
        }

        const Action act = match_keybind(config_, vk, ctrl, shift, alt);
        if (act != Action::None) {
            perform_action(static_cast<int>(act));
            return 0;
        }

        // Alt + Arrow keys to navigate between split panes
        if (alt && !ctrl && !shift) {
            if (vk == VK_LEFT)  { focus_adjacent_pane(-1, 0); return 0; }
            if (vk == VK_RIGHT) { focus_adjacent_pane(1, 0);  return 0; }
            if (vk == VK_UP)    { focus_adjacent_pane(0, -1); return 0; }
            if (vk == VK_DOWN)  { focus_adjacent_pane(0, 1);  return 0; }
        }

        if (Tab* t = active_tab(); t && t->is_settings && t->settings_view) {
            if (t->settings_view->on_keydown(vk, ctrl, shift, alt, config_, profiles_, make_settings_callbacks())) {
                cursor_blink_on_ = true;
                request_repaint();
                return 0;
            }
            return (msg == WM_SYSKEYDOWN) ? DefWindowProcW(hwnd_, msg, wp, lp) : 0;
        }

        if (SftpView* sftp = active_sftp_view(); sftp && sftp->on_key_down(vk)) {
            cursor_blink_on_ = true;
            request_repaint();
            return 0;
        }

        if (shift && !ctrl && !alt && (vk == VK_PRIOR || vk == VK_NEXT)) {
            if (Pane* p = active_pane()) {
                const int step = std::max(1, p->buffer.rows() - 2);
                p->buffer.scroll_viewport(vk == VK_PRIOR ? step : -step);
                request_repaint();
                return 0;
            }
        }

        if (Pane* p = active_pane()) {
            if (vk == VK_RETURN && (p->state == SessionState::Disconnected || p->state == SessionState::Error)) {
                connect_pane(*p);
                request_repaint();
                return 0;
            }
            if (auto seq = translate_keydown(vk, ctrl, shift, alt, p->buffer.modes())) {
                p->buffer.reset_viewport_scroll();
                p->buffer.clear_selection();
                if (vk == VK_RETURN) {
                    p->paste_highlight_pending = false;
                } else if (seq->size() == 1 && (*seq)[0] == '\x03' && !p->buffer.modes().alt_screen) {
                    // Ctrl+C arrives via translate_keydown (not WM_CHAR): strip bracketed-paste
                    // reverse-video highlight that Bash/Readline leaves behind on SIGINT.
                    const int cur_abs = p->buffer.cursor_abs_line();
                    const int start_abs = p->paste_highlight_pending ? p->paste_start_abs_line : cur_abs;
                    p->buffer.clear_inverse_in_abs_range(start_abs, cur_abs);
                    p->paste_highlight_pending = false;
                }
                p->send(*seq);
                cursor_blink_on_ = true;
                request_repaint();
                return 0;
            }
        }
        return (msg == WM_SYSKEYDOWN) ? DefWindowProcW(hwnd_, msg, wp, lp) : 0;
    }

    case WM_CHAR:
    case WM_SYSCHAR: {
        const wchar_t ch = static_cast<wchar_t>(wp);
        if (Tab* t = active_tab(); t && t->is_settings && t->settings_view) {
            if (t->settings_view->is_recording_hotkey()) return 0;
            if (t->settings_view->on_char(ch, config_, profiles_, make_settings_callbacks())) {
                cursor_blink_on_ = true;
                request_repaint();
            }
            return 0;
        }

        if (SftpView* sftp = active_sftp_view(); sftp && sftp->has_text_focus()) {
            if (sftp->on_char(ch)) {
                cursor_blink_on_ = true;
                request_repaint();
            }
            return 0;
        }

        const bool alt = (lp & (1 << 29)) != 0 && !key_down(VK_CONTROL);
        if (Pane* p = active_pane(); p && p->state == SessionState::Connected) {
            const std::string bytes = translate_char(ch, alt);
            if (!bytes.empty()) {
                p->buffer.reset_viewport_scroll();
                p->buffer.clear_selection();
                if (bytes.size() == 1 && bytes[0] == '\x03' && !p->buffer.modes().alt_screen) {
                    // Ctrl+C cancels pasted command: clear bracketed-paste reverse-video highlight
                    // that Bash/Readline leaves behind on SIGINT.
                    const int cur_abs = p->buffer.cursor_abs_line();
                    const int start_abs = p->paste_highlight_pending ? p->paste_start_abs_line : cur_abs;
                    p->buffer.clear_inverse_in_abs_range(start_abs, cur_abs);
                    p->paste_highlight_pending = false;
                }
                p->send(bytes);
                cursor_blink_on_ = true;
                request_repaint();
            }
        }
        return 0;
    }

    case WM_LBUTTONDBLCLK: {
        const int px = GET_X_LPARAM(lp);
        const int py = GET_Y_LPARAM(lp);
        const float dx = renderer_.px_to_dip(px);
        const float dy = renderer_.px_to_dip(py);
        if (Tab* t = active_tab(); t && t->is_settings && t->settings_view) {
            if (t->settings_view->on_mouse_dblclick(dx, dy, profiles_, make_settings_callbacks())) {
                request_repaint();
                return 0;
            }
        }
        if (SftpView* sftp = active_sftp_view()) {
            const RectF sftp_rc = current_sftp_rect();
            if (sftp_rc.contains(dx, dy)) {
                if (sftp->on_mouse_down(dx, dy, true)) {
                    cursor_blink_on_ = true;
                    request_repaint();
                }
                return 0;
            }
        }
        return handle_message(WM_LBUTTONDOWN, wp, lp);
    }

    case WM_LBUTTONDOWN: {
        const int px = GET_X_LPARAM(lp);
        const int py = GET_Y_LPARAM(lp);
        const float dx = renderer_.px_to_dip(px);
        const float dy = renderer_.px_to_dip(py);

        // 0. Open Direct2D context menu takes priority (click item -> execute, click outside -> dismiss)
        if (context_menu_.open) {
            const int idx = renderer_.hit_test_context_menu(context_menu_, dx, dy);
            if (idx >= 0 && static_cast<size_t>(idx) < context_menu_.items.size()) {
                execute_context_menu_command(context_menu_.items[static_cast<size_t>(idx)].command_id);
            } else {
                context_menu_.open = false;
                context_menu_.items.clear();
                context_menu_.hover_index = -1;
                request_repaint();
            }
            return 0;
        }

        // 1. Tab bar & integrated window caption button hit test
        const TabHitResult hit = renderer_.hit_test_tab_bar(px, py, tabs_.size(), current_top_actions());
        if (hit.kind == TabHitKind::WinMinimize ||
            hit.kind == TabHitKind::WinMaximize ||
            hit.kind == TabHitKind::WinClose) {
            caption_pressed_ = hit.kind;
            SetCapture(hwnd_);
            request_repaint();
            return 0;
        }
        if (hit.kind == TabHitKind::SftpButton) {
            toggle_active_sftp();
            return 0;
        }
        if (hit.kind == TabHitKind::ReconnectButton) {
            reconnect_active_pane();
            return 0;
        }
        if (hit.kind == TabHitKind::NewTabButton) {
            open_or_focus_settings_tab(SettingsCategory::Profiles);
            return 0;
        }
        if (hit.kind == TabHitKind::SettingsButton) {
            open_or_focus_settings_tab(SettingsCategory::Appearance);
            return 0;
        }
        if (hit.kind == TabHitKind::TabClose) {
            close_tab(static_cast<size_t>(hit.index));
            return 0;
        }
        if (hit.kind == TabHitKind::TabSelect) {
            // Defer select_tab() until WM_LBUTTONUP when no drag occurred, so holding & dragging
            // an inactive tab keeps the current tab visible as a split/drop target!
            drag_kind_ = DragKind::Tab;
            drag_started_ = false;
            drag_start_px_ = {px, py};
            drag_tab_idx_ = hit.index;
            const auto& t = *tabs_[static_cast<size_t>(hit.index)];
            drag_label_ = t.is_settings
                ? "Settings"
                : (const_cast<Tab&>(t).active_pane() ? const_cast<Tab&>(t).active_pane()->display_title() : "Session");
            SetCapture(hwnd_);
            return 0;
        }

        // 2. Settings tab click
        if (Tab* t = active_tab(); t && t->is_settings && t->settings_view) {
            if (t->settings_view->on_mouse_down(dx, dy, config_, profiles_, make_settings_callbacks())) {
                cursor_blink_on_ = true;
                request_repaint();
            }
            return 0;
        }

        // 2b. SFTP drawer resize handle & clicks
        if (SftpView* sftp = active_sftp_view()) {
            const RectF sftp_rc = current_sftp_rect();
            if (sftp_rc.width() > 1.0f && dy >= Renderer::kTabBarHeight) {
                if (std::abs(dx - sftp_rc.left) <= 4.0f) {
                    drag_kind_ = DragKind::SftpResize;
                    SetCapture(hwnd_);
                    return 0;
                }
                if (sftp_rc.contains(dx, dy)) {
                    if (sftp->on_mouse_down(dx, dy, false)) {
                        if (sftp->is_dragging_col()) SetCapture(hwnd_);
                        cursor_blink_on_ = true;
                        request_repaint();
                    }
                    return 0;
                }
                // Clicking outside SFTP unfocuses any SFTP text box so typing returns to terminal
                if (sftp->has_text_focus()) {
                    (void)sftp->on_mouse_down(dx, dy, false);
                    request_repaint();
                }
            }
        }

        // 3. Splitters & multi-pane terminal clicks
        if (Tab* t = active_tab(); t && !t->is_settings && t->root) {
            std::vector<PaneNode::LeafLayout> leaves;
            std::vector<PaneNode::SplitterLayout> splitters;
            collect_active_layout(leaves, splitters);

            // Check splitter drag first
            for (const auto& sp : splitters) {
                const RectF hit_rc{sp.rect.left - 3, sp.rect.top - 3, sp.rect.right + 3, sp.rect.bottom + 3};
                if (hit_rc.contains(dx, dy)) {
                    drag_kind_ = DragKind::Splitter;
                    drag_started_ = true;
                    drag_splitter_node_ = sp.node;
                    drag_splitter_parent_ = sp.parent_rect;
                    SetCapture(hwnd_);
                    return 0;
                }
            }

            const bool show_hdr = leaves.size() > 1;
            for (const auto& lf : leaves) {
                if (!lf.rect.contains(dx, dy)) continue;

                t->active_pane_id = lf.pane->id;
                update_window_title();

                // Pane header buttons & drag handle (when >1 pane)
                if (show_hdr) {
                    const PaneHeaderHit hh = renderer_.hit_test_pane_header(lf.rect, dx, dy);
                    if (hh == PaneHeaderHit::ClosePane) {
                        close_pane(lf.pane->id);
                        return 0;
                    }
                    if (hh == PaneHeaderHit::SplitRight) {
                        split_pane_by_id(lf.pane->id, SplitAxis::Horizontal);
                        return 0;
                    }
                    if (hh == PaneHeaderHit::SplitDown) {
                        split_pane_by_id(lf.pane->id, SplitAxis::Vertical);
                        return 0;
                    }
                    if (hh == PaneHeaderHit::DragBar) {
                        drag_kind_ = DragKind::Pane;
                        drag_started_ = false;
                        drag_start_px_ = {px, py};
                        drag_pane_id_ = lf.pane->id;
                        drag_label_ = lf.pane->display_title();
                        SetCapture(hwnd_);
                        request_repaint();
                        return 0;
                    }
                }

                // Pane overlay scrollbar hit-test (drag thumb or click track to jump)
                {
                    const PaneScrollbarMetrics sb = Renderer::compute_pane_scrollbar(lf.rect, show_hdr, lf.pane->buffer);
                    if (sb.visible && sb.track.contains(dx, dy)) {
                        drag_kind_ = DragKind::Scrollbar;
                        drag_scrollbar_pane_id_ = lf.pane->id;
                        drag_scrollbar_pane_rect_ = lf.rect;
                        drag_scrollbar_show_hdr_ = show_hdr;
                        if (dy >= sb.thumb.top && dy <= sb.thumb.bottom) {
                            drag_scrollbar_grab_offset_ = dy - sb.thumb.top;
                        } else {
                            // Clicked directly on track -> jump thumb center to cursor immediately
                            drag_scrollbar_grab_offset_ = sb.thumb_h * 0.5f;
                            const float travel = std::max(1.0f, sb.track_h - sb.thumb_h);
                            const float frac = std::clamp((dy - drag_scrollbar_grab_offset_ - sb.track.top) / travel, 0.0f, 1.0f);
                            const int sb_count = lf.pane->buffer.scrollback_count();
                            const int target_off = static_cast<int>(std::lround((1.0f - frac) * static_cast<float>(sb_count)));
                            lf.pane->buffer.set_viewport_offset(target_off);
                        }
                        SetCapture(hwnd_);
                        request_repaint();
                        return 0;
                    }
                    // Clicking the "-N lines" scrollback badge jumps straight back to live bottom
                    if (lf.pane->buffer.viewport_offset() > 0) {
                        const float top_y = lf.rect.top + (show_hdr ? Renderer::kPaneHeaderHeight : 0.0f) + 6.0f;
                        const float right_edge = sb.visible ? (lf.rect.right - 18.0f) : (lf.rect.right - 8.0f);
                        const RectF badge_rc{right_edge - 100.0f, top_y, right_edge, top_y + 24.0f};
                        if (badge_rc.contains(dx, dy)) {
                            lf.pane->buffer.reset_viewport_scroll();
                            request_repaint();
                            return 0;
                        }
                    }
                }

                // Terminal cell selection / mouse reporting
                int row = 0, col = 0;
                if (renderer_.dip_to_cell_in_rect(config_, lf.rect, show_hdr, dx, dy, row, col)) {
                    const bool shift = key_down(VK_SHIFT);
                    if (!shift && lf.pane->buffer.modes().mouse_tracking != MouseTracking::None) {
                        lf.pane->send(encode_mouse_event(
                            0, true, col, row, key_down(VK_CONTROL), shift, key_down(VK_MENU), lf.pane->buffer.modes()));
                        request_repaint();
                        return 0;
                    }

                    const DWORD now = GetTickCount();
                    if (!shift && now - last_click_tick_ <= GetDoubleClickTime() &&
                        row == last_click_row_ && col == last_click_col_ &&
                        selecting_pane_id_ == lf.pane->id) {
                        ++click_streak_;
                    } else {
                        click_streak_ = 1;
                    }
                    last_click_tick_ = now;
                    last_click_row_ = row;
                    last_click_col_ = col;

                    if (shift &&
                        (lf.pane->buffer.selection().active ||
                         (has_click_anchor_ && selecting_pane_id_ == lf.pane->id))) {
                        // Shift+Click extends the current selection (or from the last clicked cell, even across scrollback!)
                        const uint64_t keep_id = lf.pane->id;
                        t->root->for_each_pane([keep_id](Pane& p) {
                            if (p.id != keep_id) p.buffer.clear_selection();
                        });
                        if (lf.pane->buffer.selection().active) {
                            lf.pane->buffer.extend_selection(row, col);
                        } else {
                            lf.pane->buffer.start_selection_abs(sel_anchor_abs_line_, sel_anchor_col_);
                            lf.pane->buffer.update_selection(row, col);
                        }
                        selecting_pane_id_ = lf.pane->id;
                        selecting_ = true;
                        selection_dragged_ = true;
                        click_streak_ = 0;
                        SetCapture(hwnd_);
                    } else if (click_streak_ == 2) {
                        selecting_pane_id_ = lf.pane->id;
                        lf.pane->buffer.select_word_at(row, col);
                        selecting_ = false;
                        selection_dragged_ = false;
                    } else if (click_streak_ >= 3) {
                        selecting_pane_id_ = lf.pane->id;
                        lf.pane->buffer.select_line_at(row);
                        selecting_ = false;
                        selection_dragged_ = false;
                        click_streak_ = 0;
                    } else {
                        // Single click clears any previous highlight without marking a single cell;
                        // remembers anchor in absolute scrollback coordinates for drag or Shift+Click.
                        t->root->for_each_pane([](Pane& p) { p.buffer.clear_selection(); });
                        selecting_pane_id_ = lf.pane->id;
                        selecting_ = true;
                        selection_dragged_ = false;
                        sel_start_px_ = {px, py};
                        sel_anchor_row_ = row;
                        sel_anchor_col_ = col;
                        sel_anchor_abs_line_ = lf.pane->buffer.view_row_to_abs_line(row);
                        has_click_anchor_ = true;
                        SetCapture(hwnd_);
                    }
                    request_repaint();
                }
                return 0;
            }
        }
        return 0;
    }

    case WM_MOUSEMOVE: {
        const int px = GET_X_LPARAM(lp);
        const int py = GET_Y_LPARAM(lp);
        const float dx = renderer_.px_to_dip(px);
        const float dy = renderer_.px_to_dip(py);

        if (!mouse_tracking_leave_) {
            TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, hwnd_, 0};
            if (TrackMouseEvent(&tme)) mouse_tracking_leave_ = true;
        }

        if (context_menu_.open) {
            const int idx = renderer_.hit_test_context_menu(context_menu_, dx, dy);
            if (idx != context_menu_.hover_index) {
                context_menu_.hover_index = idx;
                request_repaint();
            }
            return 0;
        }

        // Update tab bar hover highlight (only repaint when hit actually changes!)
        const TabHitResult new_tab_hit = (drag_kind_ == DragKind::None)
            ? renderer_.hit_test_tab_bar(px, py, tabs_.size(), current_top_actions())
            : TabHitResult{};
        if (new_tab_hit.kind != hover_tab_hit_.kind || new_tab_hit.index != hover_tab_hit_.index) {
            hover_tab_hit_ = new_tab_hit;
            request_repaint();
        }

        // 0. Active SFTP column resize drag
        if (SftpView* sftp = active_sftp_view(); sftp && sftp->is_dragging_col()) {
            if (sftp->on_mouse_move(dx, dy)) request_repaint();
            return 0;
        }

        // 0b. Active SFTP drawer resize drag (reflow visually; defer SIGWINCH until mouse release)
        if (drag_kind_ == DragKind::SftpResize) {
            const RectF vp = renderer_.viewport_rect_dip();
            const float max_w = std::max(SftpView::kMinWidth, vp.width() - 220.0f);
            sftp_drawer_width_ = std::clamp(vp.right - dx, SftpView::kMinWidth, max_w);
            if (Tab* t = active_tab()) resize_tab_panes(*t, false);
            request_repaint();
            return 0;
        }

        // 0c. Active terminal scrollbar drag
        if (drag_kind_ == DragKind::Scrollbar) {
            if (Pane* p = find_pane_by_id(drag_scrollbar_pane_id_)) {
                const PaneScrollbarMetrics sb = Renderer::compute_pane_scrollbar(
                    drag_scrollbar_pane_rect_, drag_scrollbar_show_hdr_, p->buffer);
                if (sb.visible) {
                    const float travel = std::max(1.0f, sb.track_h - sb.thumb_h);
                    const float t = std::clamp((dy - drag_scrollbar_grab_offset_ - sb.track.top) / travel, 0.0f, 1.0f);
                    const int sb_count = p->buffer.scrollback_count();
                    const int target_off = static_cast<int>(std::lround((1.0f - t) * static_cast<float>(sb_count)));
                    if (target_off != p->buffer.viewport_offset()) {
                        p->buffer.set_viewport_offset(target_off);
                        request_repaint();
                    }
                }
            }
            return 0;
        }

        // 1. Active splitter resize drag (reflow visually; defer SIGWINCH until mouse release)
        if (drag_kind_ == DragKind::Splitter && drag_splitter_node_) {
            if (drag_splitter_node_->axis == SplitAxis::Horizontal) {
                const float w = std::max(1.0f, drag_splitter_parent_.width());
                drag_splitter_node_->ratio = std::clamp((dx - drag_splitter_parent_.left) / w, 0.15f, 0.85f);
            } else {
                const float h = std::max(1.0f, drag_splitter_parent_.height());
                drag_splitter_node_->ratio = std::clamp((dy - drag_splitter_parent_.top) / h, 0.15f, 0.85f);
            }
            if (Tab* t = active_tab()) resize_tab_panes(*t, false);
            request_repaint();
            return 0;
        }

        // 2. Active tab / pane drag-and-drop (across tabs, panes, AND windows!)
        if (drag_kind_ == DragKind::Tab || drag_kind_ == DragKind::Pane) {
            if (!drag_started_) {
                if (std::abs(px - drag_start_px_.x) >= 6 || std::abs(py - drag_start_px_.y) >= 6) {
                    drag_started_ = true;
                } else {
                    return 0;
                }
            }

            POINT screen_pt{px, py};
            ClientToScreen(hwnd_, &screen_pt);
            WindowManager::instance().clear_all_drag_overlays();

            MainWindow* target = WindowManager::instance().find_window_at(screen_pt);
            const bool allow_split = (drag_kind_ == DragKind::Pane) ||
                (drag_tab_idx_ >= 0 && static_cast<size_t>(drag_tab_idx_) < tabs_.size() &&
                 !tabs_[static_cast<size_t>(drag_tab_idx_)]->is_settings);

            if (target) {
                const uint64_t ignore_pid = (drag_kind_ == DragKind::Pane) ? drag_pane_id_ : 0;
                bool can_split = allow_split;
                if (target == this && drag_kind_ == DragKind::Tab) {
                    // Only split into the currently visible active tab when dragging a different tab onto it!
                    can_split = allow_split &&
                                drag_tab_idx_ >= 0 &&
                                static_cast<size_t>(drag_tab_idx_) != active_idx_ &&
                                active_idx_ < tabs_.size() &&
                                !tabs_[active_idx_]->is_settings;
                }
                target->update_drop_preview(screen_pt, drag_label_, ignore_pid, can_split);
            } else {
                // Dragging outside all ZeroTerm windows -> tear-off preview
                DragOverlay ov;
                ov.active = true;
                ov.label = drag_label_ + "  (New Window)";
                ov.cursor_x = dx;
                ov.cursor_y = dy;
                set_drag_overlay(std::move(ov));
            }
            return 0;
        }

        // 3. Settings hover
        if (Tab* t = active_tab(); t && t->is_settings && t->settings_view) {
            if (t->settings_view->on_mouse_move(dx, dy)) {
                request_repaint();
            }
            return 0;
        }

        // 3b. SFTP drawer hover
        if (SftpView* sftp = active_sftp_view()) {
            const RectF sftp_rc = current_sftp_rect();
            if (sftp_rc.contains(dx, dy)) {
                if (sftp->on_mouse_move(dx, dy)) request_repaint();
                return 0;
            } else {
                sftp->clear_hover();
            }
        }

        // 4. Splitter hover highlight + terminal drag selection / mouse reporting
        if (Tab* t = active_tab(); t && !t->is_settings && t->root) {
            std::vector<PaneNode::LeafLayout> leaves;
            std::vector<PaneNode::SplitterLayout> splitters;
            collect_active_layout(leaves, splitters);

            PaneNode* new_hover_sp = nullptr;
            for (const auto& sp : splitters) {
                const RectF hit_rc{sp.rect.left - 2, sp.rect.top - 2, sp.rect.right + 2, sp.rect.bottom + 2};
                if (hit_rc.contains(dx, dy)) {
                    new_hover_sp = sp.node;
                    break;
                }
            }
            if (new_hover_sp != hover_splitter_node_) {
                hover_splitter_node_ = new_hover_sp;
                request_repaint();
            }

            const bool show_hdr = leaves.size() > 1;
            uint64_t new_hdr_id = 0;
            PaneHeaderHit new_hdr_hit = PaneHeaderHit::None;
            if (show_hdr) {
                for (const auto& lf : leaves) {
                    const PaneHeaderHit hh = renderer_.hit_test_pane_header(lf.rect, dx, dy);
                    if (hh != PaneHeaderHit::None) {
                        new_hdr_id = lf.pane->id;
                        new_hdr_hit = hh;
                        break;
                    }
                }
            }
            if (new_hdr_id != hover_pane_hdr_id_ || new_hdr_hit != hover_pane_hdr_hit_) {
                hover_pane_hdr_id_ = new_hdr_id;
                hover_pane_hdr_hit_ = new_hdr_hit;
                request_repaint();
            }

            uint64_t new_sb_hover_id = 0;
            if (!selecting_) {
                for (const auto& lf : leaves) {
                    const PaneScrollbarMetrics sb = Renderer::compute_pane_scrollbar(lf.rect, show_hdr, lf.pane->buffer);
                    if (sb.visible && sb.track.contains(dx, dy)) {
                        new_sb_hover_id = lf.pane->id;
                        break;
                    }
                }
            }
            if (new_sb_hover_id != hover_scrollbar_pane_id_) {
                hover_scrollbar_pane_id_ = new_sb_hover_id;
                request_repaint();
            }
            for (const auto& lf : leaves) {
                if (selecting_ && lf.pane->id == selecting_pane_id_) {
                    int row = 0, col = 0;
                    const float clamped_x = std::clamp(dx, lf.rect.left, lf.rect.right);
                    const float clamped_y = std::clamp(dy, lf.rect.top + (show_hdr ? Renderer::kPaneHeaderHeight : 0.0f), lf.rect.bottom);
                    if (renderer_.dip_to_cell_in_rect(config_, lf.rect, show_hdr, clamped_x, clamped_y, row, col)) {
                        if (!selection_dragged_) {
                            const bool moved_cell = (row != sel_anchor_row_ || col != sel_anchor_col_);
                            const bool moved_px = (std::abs(px - sel_start_px_.x) >= 4 || std::abs(py - sel_start_px_.y) >= 4);
                            if (moved_cell || moved_px) {
                                selection_dragged_ = true;
                                lf.pane->buffer.start_selection_abs(sel_anchor_abs_line_, sel_anchor_col_);
                                lf.pane->buffer.update_selection(row, col);
                                request_repaint();
                            }
                        } else {
                            lf.pane->buffer.update_selection(row, col);
                            request_repaint();
                        }
                    }
                    return 0;
                }
                if (!selecting_ && lf.rect.contains(dx, dy) &&
                    (lf.pane->buffer.modes().mouse_tracking == MouseTracking::AnyEvent ||
                     (lf.pane->buffer.modes().mouse_tracking == MouseTracking::ButtonEvent && (wp & MK_LBUTTON)))) {
                    int row = 0, col = 0;
                    if (renderer_.dip_to_cell_in_rect(config_, lf.rect, show_hdr, dx, dy, row, col)) {
                        const int btn = (wp & MK_LBUTTON) ? 32 : 35;
                        lf.pane->send(encode_mouse_event(
                            btn, true, col, row, key_down(VK_CONTROL), key_down(VK_SHIFT), key_down(VK_MENU), lf.pane->buffer.modes()));
                    }
                    return 0;
                }
            }
        }
        return 0;
    }

    case WM_MOUSELEAVE:
        mouse_tracking_leave_ = false;
        if (SftpView* sftp = active_sftp_view()) {
            sftp->clear_hover();
            request_repaint();
        }
        if (hover_tab_hit_.kind != TabHitKind::None ||
            hover_splitter_node_ != nullptr ||
            hover_pane_hdr_hit_ != PaneHeaderHit::None ||
            hover_scrollbar_pane_id_ != 0) {
            hover_tab_hit_ = {};
            hover_splitter_node_ = nullptr;
            hover_pane_hdr_id_ = 0;
            hover_pane_hdr_hit_ = PaneHeaderHit::None;
            hover_scrollbar_pane_id_ = 0;
            request_repaint();
        }
        return 0;

    case WM_LBUTTONUP: {
        const int px = GET_X_LPARAM(lp);
        const int py = GET_Y_LPARAM(lp);

        if (caption_pressed_ != TabHitKind::None) {
            const TabHitKind pressed = caption_pressed_;
            caption_pressed_ = TabHitKind::None;
            ReleaseCapture();
            const TabHitResult hit = renderer_.hit_test_tab_bar(px, py, tabs_.size(), current_top_actions());
            request_repaint();
            if (hit.kind == pressed) {
                if (pressed == TabHitKind::WinMinimize) {
                    ShowWindow(hwnd_, SW_MINIMIZE);
                } else if (pressed == TabHitKind::WinMaximize) {
                    ShowWindow(hwnd_, IsZoomed(hwnd_) ? SW_RESTORE : SW_MAXIMIZE);
                } else if (pressed == TabHitKind::WinClose) {
                    PostMessageW(hwnd_, WM_CLOSE, 0, 0);
                }
            }
            return 0;
        }

        if (SftpView* sftp = active_sftp_view(); sftp && sftp->is_dragging_col()) {
            sftp->on_mouse_up();
            ReleaseCapture();
            request_repaint();
            return 0;
        }

        if (drag_kind_ == DragKind::SftpResize) {
            drag_kind_ = DragKind::None;
            ReleaseCapture();
            if (Tab* t = active_tab()) resize_tab_panes(*t, true);
            request_repaint();
            return 0;
        }

        if (drag_kind_ == DragKind::Scrollbar) {
            drag_kind_ = DragKind::None;
            drag_scrollbar_pane_id_ = 0;
            ReleaseCapture();
            request_repaint();
            return 0;
        }

        if (drag_kind_ == DragKind::Splitter) {
            drag_kind_ = DragKind::None;
            drag_started_ = false;
            drag_splitter_node_ = nullptr;
            ReleaseCapture();
            if (Tab* t = active_tab()) resize_tab_panes(*t, true);
            request_repaint();
            return 0;
        }

        if (drag_kind_ == DragKind::Tab || drag_kind_ == DragKind::Pane) {
            const DragKind kind = drag_kind_;
            const bool did_drag = drag_started_;
            const int src_tab_idx = drag_tab_idx_;
            const uint64_t src_pane_id = drag_pane_id_;

            drag_kind_ = DragKind::None;
            drag_started_ = false;
            drag_tab_idx_ = -1;
            drag_pane_id_ = 0;
            ReleaseCapture();
            WindowManager::instance().clear_all_drag_overlays();

            if (!did_drag) {
                // Plain click (no drag) -> switch cleanly to the clicked tab!
                if (kind == DragKind::Tab && src_tab_idx >= 0 && static_cast<size_t>(src_tab_idx) < tabs_.size()) {
                    select_tab(static_cast<size_t>(src_tab_idx));
                }
                return 0;
            }

            POINT screen_pt{px, py};
            ClientToScreen(hwnd_, &screen_pt);
            MainWindow* target = WindowManager::instance().find_window_at(screen_pt);

            if (kind == DragKind::Tab && src_tab_idx >= 0 && static_cast<size_t>(src_tab_idx) < tabs_.size()) {
                if (target == this) {
                    const float dx = renderer_.px_to_dip(px);
                    const float dy = renderer_.px_to_dip(py);
                    if (dy <= Renderer::kTabBarHeight + 6.0f) {
                        // Reorder tab inside this tab bar (preserving which tab is active)
                        int ins = renderer_.tab_insert_index_at(dx, tabs_.size(), current_top_actions());
                        if (ins != src_tab_idx && ins != src_tab_idx + 1) {
                            const uint64_t active_id = (active_idx_ < tabs_.size()) ? tabs_[active_idx_]->id : 0;
                            auto moving = std::move(tabs_[static_cast<size_t>(src_tab_idx)]);
                            tabs_.erase(tabs_.begin() + src_tab_idx);
                            if (ins > src_tab_idx) --ins;
                            ins = std::clamp(ins, 0, static_cast<int>(tabs_.size()));
                            tabs_.insert(tabs_.begin() + ins, std::move(moving));
                            for (size_t i = 0; i < tabs_.size(); ++i) {
                                if (tabs_[i]->id == active_id) {
                                    active_idx_ = i;
                                    break;
                                }
                            }
                            request_repaint();
                        }
                    } else if (static_cast<size_t>(src_tab_idx) != active_idx_ &&
                               active_idx_ < tabs_.size() &&
                               !tabs_[static_cast<size_t>(src_tab_idx)]->is_settings &&
                               !tabs_[active_idx_]->is_settings) {
                        // Split / merge the dragged inactive tab directly into the visible active tab!
                        auto moving = std::move(tabs_[static_cast<size_t>(src_tab_idx)]);
                        tabs_.erase(tabs_.begin() + src_tab_idx);
                        if (static_cast<size_t>(src_tab_idx) < active_idx_) --active_idx_;
                        accept_dropped_tab(std::move(moving), screen_pt, true);
                    }
                } else if (target != nullptr) {
                    // Cross-window tab transfer!
                    auto moving = std::move(tabs_[static_cast<size_t>(src_tab_idx)]);
                    tabs_.erase(tabs_.begin() + src_tab_idx);
                    if (static_cast<size_t>(src_tab_idx) < active_idx_) --active_idx_;
                    if (active_idx_ >= tabs_.size() && !tabs_.empty()) active_idx_ = tabs_.size() - 1;
                    target->accept_dropped_tab(std::move(moving), screen_pt, true);
                    SetForegroundWindow(target->hwnd());
                    if (tabs_.empty()) {
                        DestroyWindow(hwnd_);
                    } else {
                        update_window_title();
                        request_repaint();
                    }
                } else if (tabs_.size() > 1) {
                    // Tear-off outside all windows -> spawn new window!
                    auto moving = std::move(tabs_[static_cast<size_t>(src_tab_idx)]);
                    tabs_.erase(tabs_.begin() + src_tab_idx);
                    if (static_cast<size_t>(src_tab_idx) < active_idx_) --active_idx_;
                    if (active_idx_ >= tabs_.size()) active_idx_ = tabs_.size() - 1;
                    WindowManager::instance().create_window_with_tab(hinst_, std::move(moving), screen_pt);
                    update_window_title();
                    request_repaint();
                }
            } else if (kind == DragKind::Pane) {
                Tab* src_tab = active_tab();
                if (!src_tab || src_tab->is_settings || !src_tab->root) return 0;

                if (target == this) {
                    const float dx = renderer_.px_to_dip(px);
                    const float dy = renderer_.px_to_dip(py);
                    if (dy <= Renderer::kTabBarHeight + 6.0f && src_tab->pane_count() > 1) {
                        // Pop split pane out into its own tab!
                        if (auto extracted = PaneNode::extract_pane(src_tab->root, src_pane_id)) {
                            if (Pane* next = src_tab->root->first_pane()) src_tab->active_pane_id = next->id;
                            resize_tab_panes(*src_tab);
                            accept_dropped_pane(std::move(extracted), screen_pt);
                        }
                    } else {
                        // Rearrange / swap / re-split within same tab!
                        std::vector<PaneNode::LeafLayout> leaves;
                        std::vector<PaneNode::SplitterLayout> splitters;
                        collect_active_layout(leaves, splitters);
                        for (const auto& lf : leaves) {
                            if (lf.pane->id == src_pane_id || !lf.rect.contains(dx, dy)) continue;
                            const DropZone z = compute_drop_zone(lf.rect, dx, dy);
                            if (z == DropZone::Center) {
                                PaneNode::swap_panes(src_tab->root.get(), src_pane_id, lf.pane->id);
                                src_tab->active_pane_id = src_pane_id;
                                resize_tab_panes(*src_tab);
                                request_repaint();
                            } else if (z != DropZone::None) {
                                if (auto extracted = PaneNode::extract_pane(src_tab->root, src_pane_id)) {
                                    const uint64_t eid = extracted->id;
                                    PaneNode::split_at(src_tab->root, lf.pane->id, z, PaneNode::make_leaf(std::move(extracted)));
                                    src_tab->active_pane_id = eid;
                                    resize_tab_panes(*src_tab);
                                    request_repaint();
                                }
                            }
                            break;
                        }
                    }
                } else if (target != nullptr) {
                    // Move pane directly into another window!
                    if (auto extracted = PaneNode::extract_pane(src_tab->root, src_pane_id)) {
                        if (!src_tab->root) {
                            tabs_.erase(tabs_.begin() + static_cast<ptrdiff_t>(active_idx_));
                            if (active_idx_ >= tabs_.size() && !tabs_.empty()) active_idx_ = tabs_.size() - 1;
                        } else {
                            if (Pane* next = src_tab->root->first_pane()) src_tab->active_pane_id = next->id;
                            resize_tab_panes(*src_tab);
                        }
                        target->accept_dropped_pane(std::move(extracted), screen_pt);
                        SetForegroundWindow(target->hwnd());
                        if (tabs_.empty()) {
                            DestroyWindow(hwnd_);
                        } else {
                            update_window_title();
                            request_repaint();
                        }
                    }
                } else {
                    // Tear split pane out into a brand-new window!
                    if (auto extracted = PaneNode::extract_pane(src_tab->root, src_pane_id)) {
                        if (!src_tab->root) {
                            tabs_.erase(tabs_.begin() + static_cast<ptrdiff_t>(active_idx_));
                            if (active_idx_ >= tabs_.size() && !tabs_.empty()) active_idx_ = tabs_.size() - 1;
                        } else {
                            if (Pane* next = src_tab->root->first_pane()) src_tab->active_pane_id = next->id;
                            resize_tab_panes(*src_tab);
                        }
                        auto new_tab = std::make_unique<Tab>(WindowManager::next_id(), std::move(extracted));
                        WindowManager::instance().create_window_with_tab(hinst_, std::move(new_tab), screen_pt);
                        if (tabs_.empty()) {
                            DestroyWindow(hwnd_);
                        } else {
                            update_window_title();
                            request_repaint();
                        }
                    }
                }
            }
            return 0;
        }

        if (selecting_) {
            const bool did_select = selection_dragged_;
            selecting_ = false;
            selection_dragged_ = false;
            ReleaseCapture();
            if (did_select) {
                if (Pane* p = find_pane_by_id(selecting_pane_id_); p && config_.copy_on_select) {
                    const std::string sel = p->buffer.selected_text();
                    if (!sel.empty()) (void)clipboard_write_utf8(hwnd_, sel);
                }
            }
            return 0;
        }

        if (Pane* p = active_pane(); p && p->buffer.modes().mouse_tracking != MouseTracking::None) {
            std::vector<PaneNode::LeafLayout> leaves;
            std::vector<PaneNode::SplitterLayout> splitters;
            collect_active_layout(leaves, splitters);
            const bool show_hdr = leaves.size() > 1;
            const float dx = renderer_.px_to_dip(px);
            const float dy = renderer_.px_to_dip(py);
            for (const auto& lf : leaves) {
                if (lf.pane == p) {
                    int row = 0, col = 0;
                    if (renderer_.dip_to_cell_in_rect(config_, lf.rect, show_hdr, dx, dy, row, col)) {
                        p->send(encode_mouse_event(
                            0, false, col, row, key_down(VK_CONTROL), key_down(VK_SHIFT), key_down(VK_MENU), p->buffer.modes()));
                    }
                    break;
                }
            }
        }
        return 0;
    }

    case WM_RBUTTONDOWN: {
        const int px = GET_X_LPARAM(lp);
        const int py = GET_Y_LPARAM(lp);
        const float dx = renderer_.px_to_dip(px);
        const float dy = renderer_.px_to_dip(py);

        if (context_menu_.open) {
            context_menu_.open = false;
            context_menu_.items.clear();
            context_menu_.hover_index = -1;
            request_repaint();
        }

        // Right-click on '+' button -> modern Direct2D quick-launch menu (PowerShell / CMD / SSH Profiles)
        const TabHitResult hit = renderer_.hit_test_tab_bar(px, py, tabs_.size(), current_top_actions());
        if (hit.kind == TabHitKind::NewTabButton) {
            POINT spt{px, py};
            ClientToScreen(hwnd_, &spt);
            show_new_tab_context_menu(dx, dy, spt);
            return 0;
        }
        // Right-click on tab -> modern Direct2D context menu (Duplicate / Split / Move to New Window)
        if (hit.kind == TabHitKind::TabSelect || hit.kind == TabHitKind::TabClose) {
            POINT spt{px, py};
            ClientToScreen(hwnd_, &spt);
            show_tab_context_menu(static_cast<size_t>(hit.index), dx, dy, spt);
            return 0;
        }

        // Right-click on SFTP drawer -> item context menu (Download Folder / Download as .tar / Rename / Delete)
        if (Pane* sp = active_pane(); sp && sp->sftp_open && sp->sftp_view) {
            const RectF sftp_rc = current_sftp_rect();
            if (sftp_rc.width() > 0.0f && sftp_rc.contains(dx, dy)) {
                if (auto row_tgt = sp->sftp_view->hit_test_row_for_context(dx, dy)) {
                    show_sftp_context_menu(sp->id, *row_tgt, dx, dy);
                } else {
                    request_repaint();
                }
                return 0;
            }
        }

        // Right-click on terminal -> copy selection or paste
        if (Tab* t = active_tab(); t && !t->is_settings && t->root) {
            std::vector<PaneNode::LeafLayout> leaves;
            std::vector<PaneNode::SplitterLayout> splitters;
            collect_active_layout(leaves, splitters);
            for (const auto& lf : leaves) {
                if (lf.rect.contains(dx, dy)) {
                    t->active_pane_id = lf.pane->id;
                    const std::string sel = lf.pane->buffer.selected_text();
                    if (!sel.empty()) {
                        (void)clipboard_write_utf8(hwnd_, sel);
                        lf.pane->buffer.clear_selection();
                        request_repaint();
                    } else {
                        perform_action(static_cast<int>(Action::Paste));
                    }
                    return 0;
                }
            }
        }
        return 0;
    }

    case WM_MOUSEWHEEL: {
        const int delta = GET_WHEEL_DELTA_WPARAM(wp);
        if (Tab* t = active_tab(); t && t->is_settings && t->settings_view) {
            if (t->settings_view->on_mouse_wheel(delta)) {
                request_repaint();
            }
            return 0;
        }
        POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
        ScreenToClient(hwnd_, &pt);
        const float dx = renderer_.px_to_dip(pt.x);
        const float dy = renderer_.px_to_dip(pt.y);

        if (SftpView* sftp = active_sftp_view()) {
            const RectF sftp_rc = current_sftp_rect();
            if (sftp_rc.contains(dx, dy)) {
                if (sftp->on_mouse_wheel(delta)) request_repaint();
                return 0;
            }
        }

        std::vector<PaneNode::LeafLayout> leaves;
        std::vector<PaneNode::SplitterLayout> splitters;
        collect_active_layout(leaves, splitters);
        const bool show_hdr = leaves.size() > 1;

        for (const auto& lf : leaves) {
            if (!lf.rect.contains(dx, dy)) continue;
            const auto& modes = lf.pane->buffer.modes();
            const int lines = std::max(1, (std::abs(delta) * 3 + WHEEL_DELTA / 2) / WHEEL_DELTA);
            const int dir = (delta > 0) ? 1 : -1;

            if (modes.mouse_tracking != MouseTracking::None) {
                int row = 0, col = 0;
                if (renderer_.dip_to_cell_in_rect(config_, lf.rect, show_hdr, dx, dy, row, col)) {
                    const int ticks = std::max(1, std::abs(delta) / WHEEL_DELTA);
                    const std::string ev = encode_mouse_event(
                        dir > 0 ? 64 : 65, true, col, row,
                        key_down(VK_CONTROL), key_down(VK_SHIFT), key_down(VK_MENU), modes);
                    if (!ev.empty()) {
                        std::string batch;
                        batch.reserve(ev.size() * static_cast<size_t>(ticks));
                        for (int t_i = 0; t_i < ticks; ++t_i) batch += ev;
                        lf.pane->send(batch);
                    }
                }
            } else if (modes.alt_screen) {
                // Alternate Scroll Mode (?1007): translate wheel into Up/Down arrow keys
                // so vim, nano, less, man, git diff, etc. scroll seamlessly with the mouse wheel!
                if (modes.alt_scroll_mode && lf.pane->state == SessionState::Connected) {
                    if (auto seq = translate_keydown(dir > 0 ? VK_UP : VK_DOWN, false, false, false, modes)) {
                        std::string batch;
                        batch.reserve(seq->size() * static_cast<size_t>(lines));
                        for (int k = 0; k < lines; ++k) batch += *seq;
                        lf.pane->send(batch);
                    }
                }
            } else {
                lf.pane->buffer.scroll_viewport(dir * lines);
                request_repaint();
            }
            break;
        }
        return 0;
    }

    case WM_CLOSE:
        closing_.store(true, std::memory_order_release);
        KillTimer(hwnd_, kTimerBlink);
        KillTimer(hwnd_, kTimerSftpAnim);
        for (auto& t : tabs_) {
            if (!t->is_settings && t->root) {
                t->root->for_each_pane([](Pane& p) {
                    p.owner_hwnd.store(nullptr, std::memory_order_release);
                    p.disconnect();
                });
            }
        }
        tabs_.clear();
        DestroyWindow(hwnd_);
        return 0;

    case WM_DESTROY:
        return 0;

    case WM_NCDESTROY:
        SetWindowLongPtrW(hwnd_, GWLP_USERDATA, 0);
        WindowManager::instance().on_window_destroyed(this);
        return 0;

    default:
        return DefWindowProcW(hwnd_, msg, wp, lp);
    }
}

} // namespace zt::ui
