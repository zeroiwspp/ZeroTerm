#pragma once

#include "config/config.hpp"
#include "ssh/ssh_session.hpp"
#include "ui/pane_layout.hpp"
#include "ui/settings_view.hpp"
#include "ui/sftp_view.hpp"
#include "vt/buffer.hpp"

#include <d2d1_1.h>
#include <d3d11.h>
#include <dcomp.h>
#include <dwrite.h>
#include <dxgi1_2.h>
#include <windows.h>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace zt::ui {

struct TabVisual {
  std::string title;
  std::string subtitle;
  SessionState state = SessionState::Idle;
  Color accent{};
  bool has_accent = false;
  bool active = false;
  bool is_settings = false;
  int pane_count = 1;
};

struct PaneRenderItem {
  uint64_t id = 0;
  RectF rect{};
  const TerminalBuffer *buffer = nullptr;
  SessionState state = SessionState::Idle;
  std::string status_message;
  std::string title;
  bool active = false;
  bool show_header = false;
  uint8_t header_hover = 0; // PaneHeaderHit
  bool scrollbar_hovered = false;
  bool scrollbar_dragging = false;
};

struct PaneScrollbarMetrics {
  bool visible = false;
  RectF track{};
  RectF thumb{};
  float track_h = 0.0f;
  float thumb_h = 0.0f;
};

struct SplitterRenderItem {
  RectF rect{};
  bool highlighted = false;
};

struct DragOverlay {
  bool active = false;
  std::string label;
  float cursor_x = 0.0f;
  float cursor_y = 0.0f;
  int tab_insert_idx = -1;
  bool has_drop_rect = false;
  RectF drop_rect{};
  std::wstring drop_hint;
};

struct ContextMenuItem {
  UINT command_id = 0;
  std::wstring label;
  std::wstring shortcut;
  bool separator = false;
  bool danger = false;
  bool enabled = true;
};

struct ContextMenu {
  bool open = false;
  float anchor_x = 0.0f;
  float anchor_y = 0.0f;
  float width = 270.0f;
  int hover_index = -1;
  size_t target_tab_idx = 0;
  POINT screen_pt{};
  std::vector<ContextMenuItem> items;
};

enum class TabHitKind : uint8_t {
  None,
  TabSelect,
  TabClose,
  NewTabButton,
  SftpButton,
  ReconnectButton,
  SettingsButton,
  WinMinimize,
  WinMaximize,
  WinClose,
};

struct TopBarActions {
  bool show_reconnect = false;
  bool show_sftp = false;
  bool sftp_active = false;
};

struct TabHitResult {
  TabHitKind kind = TabHitKind::None;
  int index = -1;
};

enum class PaneHeaderHit : uint8_t {
  None,
  DragBar,
  SplitRight,
  SplitDown,
  ClosePane,
};

// Zero-dependency Direct2D + DirectWrite GPU-accelerated multi-pane terminal
// renderer.
class Renderer {
public:
  static constexpr float kTabBarHeight = 38.0f;
  static constexpr float kPaneHeaderHeight = 24.0f;
  static constexpr float kSplitterThickness = 4.0f;

  Renderer();
  ~Renderer();

  Renderer(const Renderer &) = delete;
  Renderer &operator=(const Renderer &) = delete;

  [[nodiscard]] bool initialize(HWND hwnd, const AppConfig &config);
  void shutdown() noexcept;

  void resize(uint32_t pixel_w, uint32_t pixel_h);
  void set_dpi(float dpi);
  bool rebuild_fonts(const AppConfig &config);
  void update_background(const AppConfig &config);
  void update_backdrop(const AppConfig &config);

  [[nodiscard]] RectF viewport_rect_dip() const noexcept;

  void compute_grid_size_for_rect(const AppConfig &config, RectF pane_rect,
                                  bool show_header, int &cols_out,
                                  int &rows_out) const noexcept;

  [[nodiscard]] bool dip_to_cell_in_rect(const AppConfig &config,
                                         RectF pane_rect, bool show_header,
                                         float dip_x, float dip_y, int &row_out,
                                         int &col_out) const noexcept;

  [[nodiscard]] PaneHeaderHit hit_test_pane_header(RectF pane_rect, float dip_x,
                                                   float dip_y) const noexcept;

  [[nodiscard]] static PaneScrollbarMetrics
  compute_pane_scrollbar(RectF pane_rect, bool show_header,
                         const TerminalBuffer &buf) noexcept;

  [[nodiscard]] TabHitResult
  hit_test_tab_bar(int px, int py, size_t tab_count,
                   TopBarActions actions = {}) const noexcept;

  [[nodiscard]] int
  tab_insert_index_at(float dip_x, size_t tab_count,
                      TopBarActions actions = {}) const noexcept;
  [[nodiscard]] float tab_slot_x(int insert_idx, size_t tab_count,
                                 TopBarActions actions = {}) const noexcept;
  [[nodiscard]] RectF
  context_menu_bounds(const ContextMenu &menu) const noexcept;
  [[nodiscard]] int hit_test_context_menu(const ContextMenu &menu, float dip_x,
                                          float dip_y) const noexcept;

  void render(const AppConfig &config, const std::vector<TabVisual> &tabs,
              const std::vector<PaneRenderItem> &panes,
              const std::vector<SplitterRenderItem> &splitters,
              SettingsView *active_settings, const ProfileStore *profiles,
              const SessionStore *sessions,
              std::string_view live_workspace_summary, SftpView *active_sftp,
              RectF sftp_rect, const DragOverlay &drag_overlay,
              const ContextMenu &context_menu, TabHitResult tab_hover,
              TabHitKind caption_pressed, TopBarActions top_actions,
              bool cursor_blink_on, bool window_focused, bool window_maximized);

  [[nodiscard]] float cell_width() const noexcept { return cell_w_; }
  [[nodiscard]] float cell_height() const noexcept { return cell_h_; }
  [[nodiscard]] float dpi() const noexcept { return dpi_; }
  [[nodiscard]] float px_to_dip(int px) const noexcept {
    return static_cast<float>(px) * 96.0f / dpi_;
  }

private:
  bool ensure_device_resources();
  bool bind_swap_chain_bitmap();
  void apply_backdrop_visual();
  void discard_device_resources() noexcept;

  void draw_tab_bar(const AppConfig &config, const std::vector<TabVisual> &tabs,
                    int insert_idx, TabHitResult tab_hover,
                    TabHitKind caption_pressed, TopBarActions top_actions,
                    bool window_focused, bool window_maximized);
  void draw_background_image(const AppConfig &config);
  bool load_bg_source_wic(const std::string &path_utf8);
  void rebuild_bg_gpu_bitmap();
  void draw_welcome(const AppConfig &config);
  void draw_pane(const AppConfig &config, const PaneRenderItem &item,
                 bool cursor_blink_on, bool window_focused);
  void draw_pane_header(const AppConfig &config, const PaneRenderItem &item);
  void draw_status_banner(const AppConfig &config, RectF pane_rect,
                          SessionState state, std::string_view message);
  void draw_drag_overlay(const AppConfig &config, const DragOverlay &overlay);
  void draw_context_menu(const AppConfig &config, const ContextMenu &menu);

  static D2D1_COLOR_F to_d2d(Color c, float alpha_scale = 1.0f) noexcept;
  static D2D1_RECT_F to_d2d_rect(RectF r) noexcept {
    return D2D1::RectF(r.left, r.top, r.right, r.bottom);
  }

  HWND hwnd_ = nullptr;
  float dpi_ = 96.0f;
  uint32_t pixel_w_ = 1280;
  uint32_t pixel_h_ = 720;

  ID2D1Factory1 *d2d_factory_ = nullptr;
  IDWriteFactory *dwrite_factory_ = nullptr;
  ID3D11Device *d3d_device_ = nullptr;
  IDXGIDevice *dxgi_device_ = nullptr;
  ID2D1Device *d2d_device_ = nullptr;
  ID2D1DeviceContext *target_ = nullptr;
  IDXGISwapChain1 *swap_chain_ = nullptr;
  ID2D1Bitmap1 *backbuffer_bitmap_ = nullptr;
  IDCompositionDevice *dcomp_device_ = nullptr;
  IDCompositionTarget *dcomp_target_ = nullptr;
  IDCompositionVisual *dcomp_visual_ = nullptr;
  struct WinCompState;
  std::unique_ptr<WinCompState> win_comp_;
  bool backdrop_blur_enabled_ = false;
  float backdrop_blur_radius_ = 16.0f;
  ID2D1SolidColorBrush *brush_ = nullptr;
  ID2D1Bitmap *bg_bitmap_ = nullptr;

  // Cached local background image (WIC decoded -> separable Gaussian blur +
  // brightness -> GPU bitmap)
  std::string bg_cached_path_;
  float bg_cached_blur_ = -1.0f;
  float bg_cached_brightness_ = -1.0f;
  uint32_t bg_src_w_ = 0;
  uint32_t bg_src_h_ = 0;
  std::vector<uint8_t> bg_src_bgra_;

  IDWriteTextFormat *font_regular_ = nullptr;
  IDWriteTextFormat *font_bold_ = nullptr;
  IDWriteTextFormat *font_italic_ = nullptr;
  IDWriteTextFormat *font_bold_italic_ = nullptr;
  IDWriteTextFormat *font_ui_ = nullptr;
  IDWriteTextFormat *font_ui_bold_ = nullptr;
  IDWriteTextFormat *font_ui_sub_ = nullptr;
  IDWriteTextFormat *font_ui_heading_ = nullptr;
  IDWriteTextFormat *font_ui_mono_ = nullptr;

  float cell_w_ = 8.0f;
  float cell_h_ = 18.0f;
  float padding_dip_ = 8.0f;
};

} // namespace zt::ui
