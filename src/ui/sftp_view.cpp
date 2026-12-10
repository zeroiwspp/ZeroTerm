#include "ui/sftp_view.hpp"
#include "core/secure_string.hpp"
#include "ssh/sftp_client.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>

namespace zt::ui {

namespace {

D2D1_COLOR_F to_d2d(Color c, float alpha = 1.0f) noexcept {
  return D2D1::ColorF(static_cast<float>(c.r) / 255.0f,
                      static_cast<float>(c.g) / 255.0f,
                      static_cast<float>(c.b) / 255.0f,
                      (static_cast<float>(c.a) / 255.0f) * alpha);
}

bool pt_in_rect(const D2D1_RECT_F &r, float x, float y) noexcept {
  return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
}

bool contains_icase(std::string_view hay, std::string_view needle) noexcept {
  if (needle.empty())
    return true;
  if (needle.size() > hay.size())
    return false;
  for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
    bool match = true;
    for (size_t j = 0; j < needle.size(); ++j) {
      const auto a = static_cast<unsigned char>(
          std::tolower(static_cast<unsigned char>(hay[i + j])));
      const auto b = static_cast<unsigned char>(
          std::tolower(static_cast<unsigned char>(needle[j])));
      if (a != b) {
        match = false;
        break;
      }
    }
    if (match)
      return true;
  }
  return false;
}

void pop_utf8_char(std::string &s) {
  while (!s.empty()) {
    const unsigned char c = static_cast<unsigned char>(s.back());
    s.pop_back();
    if ((c & 0xC0u) != 0x80u)
      break;
  }
}

void append_utf8_wchar(std::string &dst, wchar_t ch) {
  if (ch < 0x20 || ch == 0x7F)
    return;
  const std::string utf8 = wide_to_utf8(std::wstring_view(&ch, 1));
  dst.append(utf8);
}

} // namespace

void SftpView::set_status(std::string msg, bool is_error, bool auto_fade) noexcept {
  status_text_ = std::move(msg);
  status_is_error_ = is_error;
  status_auto_fade_ = !is_error && auto_fade;
  status_set_tick_ = GetTickCount64();
}

void SftpView::reset() {
  current_path_ = ".";
  active_jump_target_.clear();
  path_edit_.clear();
  filter_text_.clear();
  all_entries_.clear();
  visible_indices_.clear();
  loading_ = false;
  transferring_ = false;
  transfer_name_.clear();
  transfer_done_ = 0;
  transfer_total_ = 0;
  status_text_.clear();
  status_is_error_ = false;
  status_auto_fade_ = false;
  status_set_tick_ = 0;
  prompt_kind_ = InlinePrompt::None;
  prompt_input_.clear();
  prompt_target_name_.clear();
  focus_ = TextFocus::None;
  scroll_y_ = 0.0f;
  max_scroll_y_ = 0.0f;
  selected_vis_ = -1;
  hover_idx_ = -1;
  hover_row_ = -1;
  hits_.clear();
}

void SftpView::apply_event(const SftpEvent &ev) {
  switch (ev.kind) {
  case SftpEvent::Kind::DirListing:
    loading_ = false;
    current_path_ = ev.path;
    active_jump_target_ = ev.jump_target;
    if (focus_ != TextFocus::Path)
      path_edit_ = current_path_;
    all_entries_ = ev.entries;
    scroll_y_ = 0.0f;
    selected_vis_ = -1;
    if (status_is_error_) {
      status_text_.clear();
      status_is_error_ = false;
      status_auto_fade_ = false;
    }
    rebuild_filtered();
    break;
  case SftpEvent::Kind::TransferProgress:
    transferring_ = true;
    transfer_is_upload_ = ev.is_upload;
    transfer_name_ = ev.path;
    transfer_done_ = ev.bytes_done;
    transfer_total_ = ev.bytes_total;
    break;
  case SftpEvent::Kind::TransferDone:
    transferring_ = false;
    set_status(ev.message, false, true);
    break;
  case SftpEvent::Kind::Status:
    set_status(ev.message, false, true);
    break;
  case SftpEvent::Kind::Error:
    loading_ = false;
    transferring_ = false;
    set_status(ev.message, true, false);
    break;
  case SftpEvent::Kind::Closed:
    loading_ = false;
    transferring_ = false;
    break;
  }
}

void SftpView::rebuild_filtered() {
  visible_indices_.clear();
  visible_indices_.reserve(all_entries_.size());
  for (size_t i = 0; i < all_entries_.size(); ++i) {
    const auto &e = all_entries_[i];
    if (!show_hidden_ && !e.name.empty() && e.name[0] == '.')
      continue;
    if (!filter_text_.empty() && !contains_icase(e.name, filter_text_))
      continue;
    visible_indices_.push_back(i);
  }
  if (selected_vis_ >= static_cast<int>(visible_indices_.size())) {
    selected_vis_ = -1;
  }
}

std::string *SftpView::active_text_buf() noexcept {
  switch (focus_) {
  case TextFocus::Path:
    return &path_edit_;
  case TextFocus::Filter:
    return &filter_text_;
  case TextFocus::Prompt:
    return &prompt_input_;
  default:
    return nullptr;
  }
}

void SftpView::commit_text_focus() {
  if (focus_ == TextFocus::Path) {
    focus_ = TextFocus::None;
    if (!path_edit_.empty() && cb_.on_navigate) {
      loading_ = true;
      cb_.on_navigate(path_edit_);
    }
  } else if (focus_ == TextFocus::Prompt) {
    execute_prompt_confirm();
  } else if (focus_ == TextFocus::Filter) {
    focus_ = TextFocus::None;
  }
}

void SftpView::execute_prompt_confirm() {
  const InlinePrompt pk = prompt_kind_;
  const std::string input = prompt_input_;
  const std::string target = prompt_target_name_;
  const bool target_dir = prompt_target_is_dir_;

  prompt_kind_ = InlinePrompt::None;
  prompt_input_.clear();
  prompt_target_name_.clear();
  focus_ = TextFocus::None;

  if (pk == InlinePrompt::Mkdir) {
    if (!ssh::sftp_is_safe_entry_name(input)) {
      status_text_ = "Invalid folder name.";
      status_is_error_ = true;
      return;
    }
    if (cb_.on_mkdir) {
      cb_.on_mkdir(ssh::sftp_join_remote_path(current_path_, input));
    }
  } else if (pk == InlinePrompt::Rename) {
    if (!ssh::sftp_is_safe_entry_name(input)) {
      status_text_ = "Invalid new name.";
      status_is_error_ = true;
      return;
    }
    if (input != target && cb_.on_rename) {
      cb_.on_rename(ssh::sftp_join_remote_path(current_path_, target),
                    ssh::sftp_join_remote_path(current_path_, input));
    }
  } else if (pk == InlinePrompt::DeleteConfirm) {
    if (cb_.on_delete) {
      cb_.on_delete(ssh::sftp_join_remote_path(current_path_, target),
                    target_dir);
    }
  } else if (pk == InlinePrompt::JumpTarget) {
    std::string trimmed = input;
    while (!trimmed.empty() &&
           (trimmed.front() == ' ' || trimmed.front() == '\t'))
      trimmed.erase(trimmed.begin());
    while (!trimmed.empty() &&
           (trimmed.back() == ' ' || trimmed.back() == '\t'))
      trimmed.pop_back();
    if (trimmed.empty()) {
      loading_ = true;
      set_status("Switching SFTP back to direct host...", false, false);
      if (cb_.on_set_jump_target)
        cb_.on_set_jump_target("");
      return;
    }
    ssh::SftpJumpTarget parsed;
    if (!ssh::sftp_parse_jump_target(trimmed, parsed)) {
      set_status("Invalid target (use user@host, host!sudo_user, or sudo:user).", true, false);
      return;
    }
    const std::string canonical = ssh::sftp_format_jump_target(parsed);
    loading_ = true;
    set_status("Hopping SFTP to " + canonical + "...", false, false);
    if (cb_.on_set_jump_target)
      cb_.on_set_jump_target(canonical);
  }
}

void SftpView::render(ID2D1HwndRenderTarget *target,
                      ID2D1SolidColorBrush *brush, const SettingsFonts &fonts,
                      D2D1_RECT_F bounds, const AppConfig &config,
                      bool cursor_blink_on) {
  last_bounds_ = bounds;
  hits_.clear();

  const float w = bounds.right - bounds.left;
  const float h = bounds.bottom - bounds.top;
  if (w < 80.0f || h < 80.0f)
    return;

  const auto add_hit = [&](D2D1_RECT_F r, HitKind kind, int idx = -1) -> int {
    const int id = static_cast<int>(hits_.size());
    hits_.push_back({r, kind, idx});
    return id;
  };
  const auto is_hovered = [&](int id) noexcept {
    return id >= 0 && id == hover_idx_;
  };

  target->PushAxisAlignedClip(bounds, D2D1_ANTIALIAS_MODE_ALIASED);

  // Drawer panel surface (sleek dark surface with crisp left accent-neutral
  // hairline; softly translucent when OS DWM backdrop transparency is active)
  const float panel_alpha =
      (config.transparent_background && config.backdrop != BackdropStyle::None)
          ? std::clamp(config.opacity * 0.78f + 0.18f, 0.35f, 0.95f)
          : 0.97f;
  brush->SetColor(to_d2d(config.colors.tab_bar_bg, panel_alpha));
  target->FillRectangle(bounds, brush);
  brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.11f));
  target->FillRectangle(
      D2D1::RectF(bounds.left, bounds.top, bounds.left + 1.0f, bounds.bottom),
      brush);

  float y = bounds.top;
  const float pad = 12.0f;
  const float x0 = bounds.left + pad;
  const float x1 = bounds.right - pad;

  const auto draw_centered = [&](std::wstring_view text, IDWriteTextFormat *fmt,
                                 D2D1_RECT_F rc) {
    if (!fmt || text.empty())
      return;
    const auto prev = fmt->GetTextAlignment();
    fmt->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    target->DrawTextW(text.data(), static_cast<UINT32>(text.size()), fmt, rc,
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    fmt->SetTextAlignment(prev);
  };

  // ---- 1. Header bar (38 DIP) ----
  {
    const float hdr_h = 38.0f;
    const float cy = y + hdr_h * 0.5f;

    // Folder badge icon
    brush->SetColor(to_d2d(config.colors.accent));
    target->DrawRoundedRectangle(
        D2D1::RoundedRect(D2D1::RectF(x0, cy - 5.5f, x0 + 14.0f, cy + 5.5f),
                          2.0f, 2.0f),
        brush, 1.4f);
    target->DrawLine(D2D1::Point2F(x0 + 1.0f, cy - 5.5f),
                     D2D1::Point2F(x0 + 6.0f, cy - 5.5f), brush, 2.2f);

    brush->SetColor(to_d2d(config.colors.foreground));
    target->DrawTextW(L"SFTP", 4, fonts.body_bold,
                      D2D1::RectF(x0 + 21.0f, y, x0 + 62.0f, y + hdr_h), brush);

    // Close drawer '×' button
    const D2D1_RECT_F close_rc =
        D2D1::RectF(x1 - 24.0f, cy - 12.0f, x1, cy + 12.0f);
    const int cid = add_hit(close_rc, HitKind::CloseBtn);
    if (is_hovered(cid)) {
      brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.12f));
      target->FillRoundedRectangle(D2D1::RoundedRect(close_rc, 5.0f, 5.0f),
                                   brush);
    }
    brush->SetColor(to_d2d(is_hovered(cid) ? config.colors.foreground
                                           : config.colors.tab_inactive_fg));
    const float cx = (close_rc.left + close_rc.right) * 0.5f;
    target->DrawLine(D2D1::Point2F(cx - 4.0f, cy - 4.0f),
                     D2D1::Point2F(cx + 4.0f, cy + 4.0f), brush, 1.4f);
    target->DrawLine(D2D1::Point2F(cx + 4.0f, cy - 4.0f),
                     D2D1::Point2F(cx - 4.0f, cy + 4.0f), brush, 1.4f);

    float right_limit = close_rc.left - 6.0f;

    // If SFTP is currently hopped onto a jumped host, show compact "↩ Direct"
    // button
    const bool is_jumped = !active_jump_target_.empty();
    if (is_jumped) {
      const D2D1_RECT_F rst_rc =
          D2D1::RectF(right_limit - 66.0f, cy - 11.0f, right_limit, cy + 11.0f);
      const int rsid = add_hit(rst_rc, HitKind::JumpResetBtn);
      brush->SetColor(
          D2D1::ColorF(1.0f, 1.0f, 1.0f, is_hovered(rsid) ? 0.16f : 0.08f));
      target->FillRoundedRectangle(D2D1::RoundedRect(rst_rc, 5.0f, 5.0f),
                                   brush);
      brush->SetColor(to_d2d(is_hovered(rsid) ? config.colors.foreground
                                              : config.colors.tab_active_fg));
      draw_centered(L"↩ Direct", fonts.sub, rst_rc);
      right_limit = rst_rc.left - 6.0f;
    }

    // Clickable SFTP Target Host Pill (click to hop SFTP to any jumped host via
    // bastion!)
    if (right_limit > x0 + 82.0f) {
      const D2D1_RECT_F pill_rc =
          D2D1::RectF(x0 + 60.0f, cy - 11.0f, right_limit, cy + 11.0f);
      const int jid = add_hit(pill_rc, HitKind::JumpTargetBtn);
      if (is_jumped) {
        brush->SetColor(
            to_d2d(config.colors.accent, is_hovered(jid) ? 0.28f : 0.16f));
        target->FillRoundedRectangle(D2D1::RoundedRect(pill_rc, 5.0f, 5.0f),
                                     brush);
        brush->SetColor(to_d2d(config.colors.accent, 0.70f));
        target->DrawRoundedRectangle(D2D1::RoundedRect(pill_rc, 5.0f, 5.0f),
                                     brush, 1.0f);
        brush->SetColor(to_d2d(config.colors.accent));
      } else {
        brush->SetColor(
            D2D1::ColorF(1.0f, 1.0f, 1.0f, is_hovered(jid) ? 0.11f : 0.04f));
        target->FillRoundedRectangle(D2D1::RoundedRect(pill_rc, 5.0f, 5.0f),
                                     brush);
        if (is_hovered(jid)) {
          brush->SetColor(to_d2d(config.colors.accent, 0.55f));
          target->DrawRoundedRectangle(D2D1::RoundedRect(pill_rc, 5.0f, 5.0f),
                                       brush, 1.0f);
        }
        brush->SetColor(to_d2d(is_hovered(jid)
                                   ? config.colors.foreground
                                   : config.colors.tab_inactive_fg));
      }
      const std::wstring wh =
          is_jumped
              ? (L"↗ " + utf8_to_wide(active_jump_target_))
              : (utf8_to_wide(host_label_.empty() ? "direct" : host_label_) +
                 L"  ↗");
      target->DrawTextW(wh.c_str(), static_cast<UINT32>(wh.size()), fonts.sub,
                        D2D1::RectF(pill_rc.left + 8.0f, pill_rc.top,
                                    pill_rc.right - 6.0f, pill_rc.bottom),
                        brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }

    y += hdr_h;
    brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.07f));
    target->FillRectangle(
        D2D1::RectF(bounds.left + 1.0f, y - 1.0f, bounds.right, y), brush);
  }

  // ---- 1b. Auto-detected jumped host / sudo user banner ----
  if (!detected_jump_target_.empty() &&
      detected_jump_target_ != active_jump_target_) {
    y += 7.0f;
    const float bh = 28.0f;
    const D2D1_RECT_F brc = D2D1::RectF(x0, y, x1, y + bh);
    brush->SetColor(to_d2d(config.colors.accent, 0.13f));
    target->FillRoundedRectangle(D2D1::RoundedRect(brc, 6.0f, 6.0f), brush);
    brush->SetColor(to_d2d(config.colors.accent, 0.45f));
    target->DrawRoundedRectangle(D2D1::RoundedRect(brc, 6.0f, 6.0f), brush,
                                 1.0f);

    // Check if the host matches the current SFTP host (e.g. `sudo -u uc4 -i`)
    auto host_of = [](std::string_view spec) {
      const size_t bang = spec.find('!');
      if (bang != std::string_view::npos) spec = spec.substr(0, bang);
      const size_t at = spec.find('@');
      if (at != std::string_view::npos) spec = spec.substr(at + 1);
      const size_t dot = spec.find('.');
      const bool has_alpha = std::any_of(spec.begin(), spec.end(), [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
      });
      if (has_alpha && dot != std::string_view::npos) spec = spec.substr(0, dot);
      std::string out(spec);
      std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
      });
      return out;
    };
    const std::string cur_host = host_of(active_jump_target_.empty() ? host_label_ : active_jump_target_);
    const std::string det_host = host_of(detected_jump_target_);
    const bool same_host_user_switch = !cur_host.empty() && cur_host == det_host;

    const D2D1_RECT_F hop_rc = D2D1::RectF(brc.right - 92.0f, brc.top + 3.0f,
                                           brc.right - 4.0f, brc.bottom - 3.0f);
    const int hid = add_hit(hop_rc, HitKind::JumpToDetectedBtn);
    brush->SetColor(
        to_d2d(config.colors.accent, is_hovered(hid) ? 1.0f : 0.85f));
    target->FillRoundedRectangle(D2D1::RoundedRect(hop_rc, 4.0f, 4.0f), brush);
    brush->SetColor(D2D1::ColorF(0.05f, 0.07f, 0.10f, 1.0f));
    draw_centered(same_host_user_switch ? L"↗ Switch SFTP" : L"↗ Hop SFTP",
                  fonts.body_bold, hop_rc);

    const std::wstring wdet =
        (same_host_user_switch ? L"Switched to " : L"Jumped to ") +
        utf8_to_wide(detected_jump_target_);
    brush->SetColor(to_d2d(config.colors.foreground));
    target->DrawTextW(
        wdet.c_str(), static_cast<UINT32>(wdet.size()), fonts.sub,
        D2D1::RectF(brc.left + 10.0f, brc.top, hop_rc.left - 8.0f, brc.bottom),
        brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    y += bh + 2.0f;
  }

  // ---- 2. Path navigation bar (36 DIP) ----
  {
    y += 8.0f;
    const float bh = 28.0f;
    const float cy = y + bh * 0.5f;

    // Up button (↑)
    const D2D1_RECT_F up_rc = D2D1::RectF(x0, y, x0 + 28.0f, y + bh);
    const int uid = add_hit(up_rc, HitKind::UpBtn);
    brush->SetColor(
        D2D1::ColorF(1.0f, 1.0f, 1.0f, is_hovered(uid) ? 0.14f : 0.06f));
    target->FillRoundedRectangle(D2D1::RoundedRect(up_rc, 5.0f, 5.0f), brush);
    brush->SetColor(to_d2d(is_hovered(uid) ? config.colors.foreground
                                           : config.colors.tab_inactive_fg));
    const float ucx = (up_rc.left + up_rc.right) * 0.5f;
    target->DrawLine(D2D1::Point2F(ucx, cy + 5.0f),
                     D2D1::Point2F(ucx, cy - 4.5f), brush, 1.5f);
    target->DrawLine(D2D1::Point2F(ucx - 4.0f, cy - 0.5f),
                     D2D1::Point2F(ucx, cy - 4.8f), brush, 1.5f);
    target->DrawLine(D2D1::Point2F(ucx + 4.0f, cy - 0.5f),
                     D2D1::Point2F(ucx, cy - 4.8f), brush, 1.5f);

    // Refresh button (↻)
    const D2D1_RECT_F ref_rc = D2D1::RectF(x0 + 32.0f, y, x0 + 60.0f, y + bh);
    const int rid = add_hit(ref_rc, HitKind::RefreshBtn);
    brush->SetColor(
        D2D1::ColorF(1.0f, 1.0f, 1.0f, is_hovered(rid) ? 0.14f : 0.06f));
    target->FillRoundedRectangle(D2D1::RoundedRect(ref_rc, 5.0f, 5.0f), brush);
    brush->SetColor(to_d2d(is_hovered(rid) ? config.colors.foreground
                                           : config.colors.tab_inactive_fg));
    const float rcx = (ref_rc.left + ref_rc.right) * 0.5f;
    target->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(rcx, cy), 4.8f, 4.8f),
                        brush, 1.4f);
    target->DrawLine(D2D1::Point2F(rcx + 2.5f, cy - 5.2f),
                     D2D1::Point2F(rcx + 5.5f, cy - 2.2f), brush, 1.5f);

    // Editable remote path input box
    const D2D1_RECT_F path_rc = D2D1::RectF(x0 + 66.0f, y, x1, y + bh);
    const int pid = add_hit(path_rc, HitKind::PathInput);
    const bool path_focused = (focus_ == TextFocus::Path);
    brush->SetColor(to_d2d(config.colors.background, 0.92f));
    target->FillRoundedRectangle(D2D1::RoundedRect(path_rc, 5.0f, 5.0f), brush);
    brush->SetColor(
        path_focused
            ? to_d2d(config.colors.accent)
            : D2D1::ColorF(1.0f, 1.0f, 1.0f, is_hovered(pid) ? 0.22f : 0.11f));
    target->DrawRoundedRectangle(D2D1::RoundedRect(path_rc, 5.0f, 5.0f), brush,
                                 path_focused ? 1.4f : 1.0f);

    std::string shown = path_focused ? path_edit_ : current_path_;
    if (path_focused && cursor_blink_on)
      shown.push_back('|');
    const std::wstring wp = utf8_to_wide(shown);
    brush->SetColor(to_d2d(config.colors.foreground));
    target->DrawTextW(wp.c_str(), static_cast<UINT32>(wp.size()), fonts.mono,
                      D2D1::RectF(path_rc.left + 8.0f, path_rc.top,
                                  path_rc.right - 8.0f, path_rc.bottom),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

    y += bh + 8.0f;
  }

  // ---- 3. Action toolbar (Upload, New Folder, Hidden toggle, Filter box) ----
  {
    const float bh = 26.0f;
    float bx = x0;

    // Upload button (accent pill)
    const D2D1_RECT_F up_rc = D2D1::RectF(bx, y, bx + 72.0f, y + bh);
    const int ulid = add_hit(up_rc, HitKind::UploadBtn);
    brush->SetColor(
        to_d2d(config.colors.accent, is_hovered(ulid) ? 0.95f : 0.80f));
    target->FillRoundedRectangle(D2D1::RoundedRect(up_rc, 5.0f, 5.0f), brush);
    brush->SetColor(D2D1::ColorF(0.05f, 0.07f, 0.10f, 1.0f));
    draw_centered(L"↑ Upload", fonts.body_bold, up_rc);
    bx += 78.0f;

    // New Folder button
    const D2D1_RECT_F mk_rc = D2D1::RectF(bx, y, bx + 86.0f, y + bh);
    const int mkid = add_hit(mk_rc, HitKind::MkdirBtn);
    brush->SetColor(
        D2D1::ColorF(1.0f, 1.0f, 1.0f, is_hovered(mkid) ? 0.14f : 0.07f));
    target->FillRoundedRectangle(D2D1::RoundedRect(mk_rc, 5.0f, 5.0f), brush);
    brush->SetColor(to_d2d(is_hovered(mkid) ? config.colors.foreground
                                            : config.colors.tab_active_fg));
    draw_centered(L"+ Folder", fonts.sub, mk_rc);
    bx += 92.0f;

    // Hidden files (.dotfiles) toggle
    const D2D1_RECT_F hid_rc = D2D1::RectF(bx, y, bx + 34.0f, y + bh);
    const int hid = add_hit(hid_rc, HitKind::HiddenToggle);
    if (show_hidden_) {
      brush->SetColor(
          to_d2d(config.colors.accent, is_hovered(hid) ? 0.34f : 0.22f));
      target->FillRoundedRectangle(D2D1::RoundedRect(hid_rc, 5.0f, 5.0f),
                                   brush);
      brush->SetColor(to_d2d(config.colors.accent, 0.75f));
      target->DrawRoundedRectangle(D2D1::RoundedRect(hid_rc, 5.0f, 5.0f), brush,
                                   1.0f);
      brush->SetColor(to_d2d(config.colors.accent));
    } else {
      brush->SetColor(
          D2D1::ColorF(1.0f, 1.0f, 1.0f, is_hovered(hid) ? 0.14f : 0.06f));
      target->FillRoundedRectangle(D2D1::RoundedRect(hid_rc, 5.0f, 5.0f),
                                   brush);
      brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
    }
    draw_centered(L".*", fonts.mono, hid_rc);
    bx += 40.0f;

    // Filter search input (remaining width)
    if (x1 - bx >= 68.0f) {
      const D2D1_RECT_F flt_rc = D2D1::RectF(bx, y, x1, y + bh);
      const int fid = add_hit(flt_rc, HitKind::FilterInput);
      const bool flt_focus = (focus_ == TextFocus::Filter);
      brush->SetColor(to_d2d(config.colors.background, 0.85f));
      target->FillRoundedRectangle(D2D1::RoundedRect(flt_rc, 5.0f, 5.0f),
                                   brush);
      brush->SetColor(flt_focus
                          ? to_d2d(config.colors.accent)
                          : D2D1::ColorF(1.0f, 1.0f, 1.0f,
                                         is_hovered(fid) ? 0.20f : 0.10f));
      target->DrawRoundedRectangle(D2D1::RoundedRect(flt_rc, 5.0f, 5.0f), brush,
                                   flt_focus ? 1.3f : 1.0f);

      if (filter_text_.empty() && !flt_focus) {
        brush->SetColor(to_d2d(config.colors.tab_inactive_fg, 0.65f));
        target->DrawTextW(L"Filter...", 9, fonts.sub,
                          D2D1::RectF(flt_rc.left + 8.0f, flt_rc.top,
                                      flt_rc.right - 6.0f, flt_rc.bottom),
                          brush);
      } else {
        std::string f = filter_text_;
        if (flt_focus && cursor_blink_on)
          f.push_back('|');
        const std::wstring wf = utf8_to_wide(f);
        brush->SetColor(to_d2d(config.colors.foreground));
        target->DrawTextW(wf.c_str(), static_cast<UINT32>(wf.size()), fonts.sub,
                          D2D1::RectF(flt_rc.left + 8.0f, flt_rc.top,
                                      flt_rc.right - 6.0f, flt_rc.bottom),
                          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
      }
    }

    y += bh + 8.0f;
  }

  // ---- 4. Optional inline prompt strip (Mkdir / Rename / Delete confirmation)
  // ----
  if (prompt_kind_ != InlinePrompt::None) {
    const float ph = 34.0f;
    const D2D1_RECT_F prc = D2D1::RectF(x0, y, x1, y + ph);
    const bool is_del = (prompt_kind_ == InlinePrompt::DeleteConfirm);

    brush->SetColor(is_del ? D2D1::ColorF(0.85f, 0.25f, 0.25f, 0.16f)
                           : to_d2d(config.colors.accent, 0.12f));
    target->FillRoundedRectangle(D2D1::RoundedRect(prc, 6.0f, 6.0f), brush);
    brush->SetColor(is_del ? D2D1::ColorF(0.95f, 0.42f, 0.40f, 0.55f)
                           : to_d2d(config.colors.accent, 0.50f));
    target->DrawRoundedRectangle(D2D1::RoundedRect(prc, 6.0f, 6.0f), brush,
                                 1.0f);

    const D2D1_RECT_F cancel_rc = D2D1::RectF(
        prc.right - 56.0f, prc.top + 5.0f, prc.right - 6.0f, prc.bottom - 5.0f);
    const D2D1_RECT_F ok_rc =
        D2D1::RectF(cancel_rc.left - 62.0f, prc.top + 5.0f,
                    cancel_rc.left - 6.0f, prc.bottom - 5.0f);
    const int ok_id = add_hit(ok_rc, HitKind::PromptConfirm);
    const int can_id = add_hit(cancel_rc, HitKind::PromptCancel);

    if (is_del) {
      const std::wstring wq =
          L"Delete '" + utf8_to_wide(prompt_target_name_) + L"'?";
      brush->SetColor(D2D1::ColorF(1.0f, 0.78f, 0.76f, 1.0f));
      target->DrawTextW(
          wq.c_str(), static_cast<UINT32>(wq.size()), fonts.body_bold,
          D2D1::RectF(prc.left + 10.0f, prc.top, ok_rc.left - 8.0f, prc.bottom),
          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    } else {
      const D2D1_RECT_F inp_rc =
          D2D1::RectF(prc.left + 6.0f, prc.top + 5.0f, ok_rc.left - 8.0f,
                      prc.bottom - 5.0f);
      (void)add_hit(inp_rc, HitKind::PromptInput);
      brush->SetColor(to_d2d(config.colors.background, 0.95f));
      target->FillRoundedRectangle(D2D1::RoundedRect(inp_rc, 4.0f, 4.0f),
                                   brush);
      brush->SetColor(to_d2d(config.colors.accent, 0.85f));
      target->DrawRoundedRectangle(D2D1::RoundedRect(inp_rc, 4.0f, 4.0f), brush,
                                   1.1f);
      std::string val = prompt_input_;
      if (val.empty() && prompt_kind_ == InlinePrompt::JumpTarget) {
        brush->SetColor(to_d2d(config.colors.tab_inactive_fg, 0.72f));
        const wchar_t *placeholder =
            L"Target: user@host[:port], host!sudo, or sudo:user (empty = direct)";
        target->DrawTextW(placeholder,
                          static_cast<UINT32>(std::wcslen(placeholder)),
                          fonts.sub,
                          D2D1::RectF(inp_rc.left + 7.0f, inp_rc.top,
                                      inp_rc.right - 6.0f, inp_rc.bottom),
                          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
      } else {
        if (focus_ == TextFocus::Prompt && cursor_blink_on)
          val.push_back('|');
        const std::wstring wv = utf8_to_wide(val);
        brush->SetColor(to_d2d(config.colors.foreground));
        target->DrawTextW(wv.c_str(), static_cast<UINT32>(wv.size()), fonts.sub,
                          D2D1::RectF(inp_rc.left + 7.0f, inp_rc.top,
                                      inp_rc.right - 6.0f, inp_rc.bottom),
                          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
      }
    }

    // Confirm button
    brush->SetColor(is_del ? D2D1::ColorF(0.86f, 0.24f, 0.22f,
                                          is_hovered(ok_id) ? 1.0f : 0.85f)
                           : to_d2d(config.colors.accent,
                                    is_hovered(ok_id) ? 1.0f : 0.85f));
    target->FillRoundedRectangle(D2D1::RoundedRect(ok_rc, 4.0f, 4.0f), brush);
    brush->SetColor(is_del ? D2D1::ColorF(1.0f, 1.0f, 1.0f, 1.0f)
                           : D2D1::ColorF(0.05f, 0.07f, 0.10f, 1.0f));
    const std::wstring ok_lbl =
        is_del ? L"Delete"
               : (prompt_kind_ == InlinePrompt::Mkdir
                      ? L"Create"
                      : (prompt_kind_ == InlinePrompt::JumpTarget ? L"Hop"
                                                                  : L"Save"));
    draw_centered(ok_lbl, fonts.body_bold, ok_rc);

    // Cancel button
    brush->SetColor(
        D2D1::ColorF(1.0f, 1.0f, 1.0f, is_hovered(can_id) ? 0.16f : 0.08f));
    target->FillRoundedRectangle(D2D1::RoundedRect(cancel_rc, 4.0f, 4.0f),
                                 brush);
    brush->SetColor(to_d2d(config.colors.foreground));
    draw_centered(L"Cancel", fonts.sub, cancel_rc);

    y += ph + 8.0f;
  }

  // ---- 5. Column headers (with draggable resize dividers) ----
  const float footer_h = transferring_ ? 48.0f : 30.0f;
  const float list_bottom = bounds.bottom - footer_h;
  const bool show_mtime = (w >= 500.0f);
  const bool show_owner = (w >= 390.0f);
  const bool show_perms = (w >= 330.0f);

  // Clamp column widths gracefully so Name always retains >= 90 DIP
  float col_size_w = std::clamp(col_size_w_, 44.0f, 150.0f);
  float col_owner_w =
      show_owner ? std::clamp(col_owner_w_, 56.0f, 280.0f) : 0.0f;
  float col_perms_w =
      show_perms ? std::clamp(col_perms_w_, 56.0f, 140.0f) : 0.0f;
  float col_mtime_w =
      show_mtime ? std::clamp(col_mtime_w_, 72.0f, 180.0f) : 0.0f;
  const float avail_cols = std::max(100.0f, (x1 - x0) - 96.0f);
  const float right_sum = col_size_w + col_owner_w + col_perms_w + col_mtime_w;
  if (right_sum > avail_cols && right_sum > 1.0f) {
    const float scale = avail_cols / right_sum;
    col_size_w *= scale;
    col_owner_w *= scale;
    col_perms_w *= scale;
    col_mtime_w *= scale;
  }
  const float col_name_r =
      x1 - col_size_w - col_owner_w - col_perms_w - col_mtime_w;

  {
    const float ch = 24.0f;
    auto draw_divider = [&](float div_x, int col_idx) {
      const D2D1_RECT_F hit_rc =
          D2D1::RectF(div_x - 5.0f, y, div_x + 5.0f, y + ch);
      const int hid = add_hit(hit_rc, HitKind::ColDivider, col_idx);
      const bool active = (drag_col_idx_ == col_idx) || is_hovered(hid);
      brush->SetColor(active ? to_d2d(config.colors.accent, 0.90f)
                             : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f));
      target->FillRectangle(
          D2D1::RectF(div_x - (active ? 1.0f : 0.5f), y + 4.0f,
                      div_x + (active ? 1.0f : 0.5f), y + ch - 4.0f),
          brush);
    };

    brush->SetColor(to_d2d(config.colors.tab_inactive_fg, 0.78f));
    target->DrawTextW(L"Name", 4, fonts.sub,
                      D2D1::RectF(x0 + 24.0f, y, col_name_r - 6.0f, y + ch),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

    draw_divider(col_name_r - 4.0f, 0);
    brush->SetColor(to_d2d(config.colors.tab_inactive_fg, 0.78f));
    target->DrawTextW(L"Size", 4, fonts.sub,
                      D2D1::RectF(col_name_r + 2.0f, y,
                                  col_name_r + col_size_w - 6.0f, y + ch),
                      brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

    float cx_col = col_name_r + col_size_w;
    if (show_owner) {
      draw_divider(cx_col - 4.0f, 1);
      brush->SetColor(to_d2d(config.colors.tab_inactive_fg, 0.78f));
      target->DrawTextW(
          L"Owner", 5, fonts.sub,
          D2D1::RectF(cx_col + 2.0f, y, cx_col + col_owner_w - 6.0f, y + ch),
          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
      cx_col += col_owner_w;
    }
    if (show_perms) {
      draw_divider(cx_col - 4.0f, 2);
      brush->SetColor(to_d2d(config.colors.tab_inactive_fg, 0.78f));
      target->DrawTextW(
          L"Perms", 5, fonts.sub,
          D2D1::RectF(cx_col + 2.0f, y, cx_col + col_perms_w - 6.0f, y + ch),
          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
      cx_col += col_perms_w;
    }
    if (show_mtime) {
      draw_divider(cx_col - 4.0f, 3);
      brush->SetColor(to_d2d(config.colors.tab_inactive_fg, 0.78f));
      target->DrawTextW(L"Modified", 8, fonts.sub,
                        D2D1::RectF(cx_col + 2.0f, y, x1, y + ch), brush,
                        D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }
    y += ch;
    brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.07f));
    target->FillRectangle(
        D2D1::RectF(bounds.left + 1.0f, y - 1.0f, bounds.right, y), brush);
  }

  // ---- 6. Scrollable File List ----
  const D2D1_RECT_F list_rc = D2D1::RectF(bounds.left + 1.0f, y, bounds.right,
                                          std::max(y + 1.0f, list_bottom));
  const float list_h = list_rc.bottom - list_rc.top;
  const float row_h = 30.0f;
  const float total_h =
      static_cast<float>(visible_indices_.size()) * row_h + 8.0f;
  max_scroll_y_ = std::max(0.0f, total_h - list_h);
  scroll_y_ = std::clamp(scroll_y_, 0.0f, max_scroll_y_);

  target->PushAxisAlignedClip(list_rc, D2D1_ANTIALIAS_MODE_ALIASED);

  if (loading_ && visible_indices_.empty()) {
    brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
    target->DrawTextW(
        L"Connecting SFTP subsystem & loading directory...", 46, fonts.sub,
        D2D1::RectF(x0 + 8.0f, list_rc.top + 18.0f, x1, list_rc.top + 44.0f),
        brush);
  } else if (visible_indices_.empty()) {
    brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
    const std::wstring wempty =
        filter_text_.empty()
            ? L"Empty directory — drop files here or click Upload."
            : L"No matching files.";
    target->DrawTextW(
        wempty.c_str(), static_cast<UINT32>(wempty.size()), fonts.sub,
        D2D1::RectF(x0 + 8.0f, list_rc.top + 18.0f, x1, list_rc.top + 44.0f),
        brush);
  } else {
    const size_t first_row =
        static_cast<size_t>(std::max(0.0f, std::floor(scroll_y_ / row_h)));
    for (size_t vi = first_row; vi < visible_indices_.size(); ++vi) {
      const float ry =
          list_rc.top + 2.0f + static_cast<float>(vi) * row_h - scroll_y_;
      if (ry > list_rc.bottom)
        break;
      if (ry + row_h < list_rc.top)
        continue;

      const auto &entry = all_entries_[visible_indices_[vi]];
      const D2D1_RECT_F rrc = D2D1::RectF(
          bounds.left + 6.0f, ry, bounds.right - 8.0f, ry + row_h - 1.0f);
      const bool is_sel = (static_cast<int>(vi) == selected_vis_);
      const bool is_row_hov = (static_cast<int>(vi) == hover_row_);

      if (is_sel) {
        brush->SetColor(to_d2d(config.colors.accent, 0.20f));
        target->FillRoundedRectangle(D2D1::RoundedRect(rrc, 5.0f, 5.0f), brush);
      } else if (is_row_hov) {
        brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.065f));
        target->FillRoundedRectangle(D2D1::RoundedRect(rrc, 5.0f, 5.0f), brush);
      }

      const float rcy = (rrc.top + rrc.bottom) * 0.5f;

      // Folder / file / symlink crisp vector icon
      if (entry.navigable()) {
        brush->SetColor(D2D1::ColorF(0.95f, 0.74f, 0.30f, 0.95f));
        target->FillRoundedRectangle(
            D2D1::RoundedRect(
                D2D1::RectF(x0 + 1.0f, rcy - 4.0f, x0 + 14.5f, rcy + 5.0f),
                1.8f, 1.8f),
            brush);
        target->FillRoundedRectangle(
            D2D1::RoundedRect(
                D2D1::RectF(x0 + 1.0f, rcy - 6.0f, x0 + 7.5f, rcy - 3.0f), 1.0f,
                1.0f),
            brush);
      } else {
        brush->SetColor(to_d2d(config.colors.tab_inactive_fg, 0.90f));
        target->DrawRoundedRectangle(
            D2D1::RoundedRect(
                D2D1::RectF(x0 + 2.5f, rcy - 6.0f, x0 + 13.0f, rcy + 6.0f),
                1.5f, 1.5f),
            brush, 1.2f);
        target->DrawLine(D2D1::Point2F(x0 + 5.0f, rcy - 1.5f),
                         D2D1::Point2F(x0 + 10.5f, rcy - 1.5f), brush, 1.0f);
        target->DrawLine(D2D1::Point2F(x0 + 5.0f, rcy + 2.0f),
                         D2D1::Point2F(x0 + 10.5f, rcy + 2.0f), brush, 1.0f);
      }
      if (entry.is_symlink) {
        brush->SetColor(to_d2d(config.colors.accent));
        target->FillEllipse(
            D2D1::Ellipse(D2D1::Point2F(x0 + 14.5f, rcy + 4.5f), 2.5f, 2.5f),
            brush);
      }

      // On hovered row, show crisp inline action buttons (Download / Rename /
      // Delete) on the right
      float text_right = col_name_r - 6.0f;
      if (is_row_hov) {
        const float btn_w = 24.0f;
        const float btn_y0 = rcy - 10.0f;
        const float btn_y1 = rcy + 10.0f;

        const D2D1_RECT_F del_rc = D2D1::RectF(rrc.right - btn_w - 2.0f, btn_y0,
                                               rrc.right - 2.0f, btn_y1);
        const D2D1_RECT_F ren_rc = D2D1::RectF(
            del_rc.left - btn_w - 2.0f, btn_y0, del_rc.left - 2.0f, btn_y1);
        float actions_left = ren_rc.left;

        if (!entry.navigable()) {
          const D2D1_RECT_F dl_rc = D2D1::RectF(
              ren_rc.left - btn_w - 2.0f, btn_y0, ren_rc.left - 2.0f, btn_y1);
          actions_left = dl_rc.left;
          const int dl_id =
              add_hit(dl_rc, HitKind::RowDownload, static_cast<int>(vi));
          brush->SetColor(
              to_d2d(config.colors.accent, is_hovered(dl_id) ? 0.35f : 0.16f));
          target->FillRoundedRectangle(D2D1::RoundedRect(dl_rc, 4.0f, 4.0f),
                                       brush);
          brush->SetColor(to_d2d(config.colors.accent));
          const float dcx = (dl_rc.left + dl_rc.right) * 0.5f;
          target->DrawLine(D2D1::Point2F(dcx, rcy - 4.5f),
                           D2D1::Point2F(dcx, rcy + 3.5f), brush, 1.4f);
          target->DrawLine(D2D1::Point2F(dcx - 3.2f, rcy + 0.5f),
                           D2D1::Point2F(dcx, rcy + 4.0f), brush, 1.4f);
          target->DrawLine(D2D1::Point2F(dcx + 3.2f, rcy + 0.5f),
                           D2D1::Point2F(dcx, rcy + 4.0f), brush, 1.4f);
        }

        // Rename icon button (pencil stroke)
        const int ren_id =
            add_hit(ren_rc, HitKind::RowRename, static_cast<int>(vi));
        brush->SetColor(
            D2D1::ColorF(1.0f, 1.0f, 1.0f, is_hovered(ren_id) ? 0.22f : 0.09f));
        target->FillRoundedRectangle(D2D1::RoundedRect(ren_rc, 4.0f, 4.0f),
                                     brush);
        brush->SetColor(to_d2d(config.colors.foreground));
        const float rncx = (ren_rc.left + ren_rc.right) * 0.5f;
        target->DrawLine(D2D1::Point2F(rncx - 3.5f, rcy + 3.5f),
                         D2D1::Point2F(rncx + 3.5f, rcy - 3.5f), brush, 1.4f);
        target->DrawLine(D2D1::Point2F(rncx - 4.0f, rcy + 4.5f),
                         D2D1::Point2F(rncx + 4.0f, rcy + 4.5f), brush, 1.0f);

        // Delete icon button (red ×)
        const int del_id =
            add_hit(del_rc, HitKind::RowDelete, static_cast<int>(vi));
        brush->SetColor(D2D1::ColorF(0.95f, 0.30f, 0.28f,
                                     is_hovered(del_id) ? 0.36f : 0.15f));
        target->FillRoundedRectangle(D2D1::RoundedRect(del_rc, 4.0f, 4.0f),
                                     brush);
        brush->SetColor(D2D1::ColorF(1.0f, 0.58f, 0.55f, 1.0f));
        const float xcx = (del_rc.left + del_rc.right) * 0.5f;
        target->DrawLine(D2D1::Point2F(xcx - 3.2f, rcy - 3.2f),
                         D2D1::Point2F(xcx + 3.2f, rcy + 3.2f), brush, 1.35f);
        target->DrawLine(D2D1::Point2F(xcx + 3.2f, rcy - 3.2f),
                         D2D1::Point2F(xcx - 3.2f, rcy + 3.2f), brush, 1.35f);

        text_right = std::min(text_right, actions_left - 6.0f);
      }

      // Register row hit AFTER action buttons so action buttons take priority
      // in hit test
      (void)add_hit(rrc, HitKind::Row, static_cast<int>(vi));

      // Entry name
      const std::wstring wname = utf8_to_wide(entry.name);
      brush->SetColor(to_d2d(entry.navigable() ? config.colors.foreground
                                               : config.colors.tab_active_fg));
      target->DrawTextW(wname.c_str(), static_cast<UINT32>(wname.size()),
                        entry.navigable() ? fonts.body_bold : fonts.body,
                        D2D1::RectF(x0 + 22.0f, rrc.top,
                                    std::max(x0 + 40.0f, text_right),
                                    rrc.bottom),
                        brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

      if (!is_row_hov) {
        // Size
        const std::wstring wsz =
            entry.navigable()
                ? L"—"
                : utf8_to_wide(entry.attrs.has_size()
                                   ? ssh::sftp_format_size(entry.attrs.size)
                                   : "—");
        brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
        target->DrawTextW(
            wsz.c_str(), static_cast<UINT32>(wsz.size()), fonts.sub,
            D2D1::RectF(col_name_r + 2.0f, rrc.top,
                        col_name_r + col_size_w - 6.0f, rrc.bottom),
            brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

        float cx_col = col_name_r + col_size_w;
        if (show_owner) {
          const std::wstring wown = utf8_to_wide(entry.display_owner());
          target->DrawTextW(
              wown.c_str(), static_cast<UINT32>(wown.size()), fonts.mono,
              D2D1::RectF(cx_col + 2.0f, rrc.top, cx_col + col_owner_w - 6.0f,
                          rrc.bottom),
              brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
          cx_col += col_owner_w;
        }
        if (show_perms) {
          const std::wstring wpm =
              utf8_to_wide(entry.attrs.format_permissions());
          target->DrawTextW(
              wpm.c_str(), static_cast<UINT32>(wpm.size()), fonts.mono,
              D2D1::RectF(cx_col + 2.0f, rrc.top, cx_col + col_perms_w - 6.0f,
                          rrc.bottom),
              brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
          cx_col += col_perms_w;
        }
        if (show_mtime) {
          const std::wstring wmt =
              utf8_to_wide(ssh::sftp_format_mtime(entry.attrs.mtime));
          target->DrawTextW(wmt.c_str(), static_cast<UINT32>(wmt.size()),
                            fonts.sub,
                            D2D1::RectF(cx_col + 2.0f, rrc.top, x1, rrc.bottom),
                            brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        }
      }
    }

    // Subtle scrollbar thumb
    if (max_scroll_y_ > 1.0f) {
      const float frac = std::clamp(list_h / total_h, 0.08f, 1.0f);
      const float thumb_h = std::max(24.0f, list_h * frac);
      const float thumb_y =
          list_rc.top + (scroll_y_ / max_scroll_y_) * (list_h - thumb_h);
      brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.18f));
      target->FillRoundedRectangle(
          D2D1::RoundedRect(D2D1::RectF(bounds.right - 5.0f, thumb_y,
                                        bounds.right - 1.5f, thumb_y + thumb_h),
                            2.0f, 2.0f),
          brush);
    }
  }

  target->PopAxisAlignedClip();

  // ---- 7. Footer (Transfer progress bar OR item count + status toast) ----
  {
    const D2D1_RECT_F frc = D2D1::RectF(bounds.left + 1.0f, list_bottom,
                                        bounds.right, bounds.bottom);
    brush->SetColor(to_d2d(config.colors.background, 0.85f));
    target->FillRectangle(frc, brush);
    brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.08f));
    target->FillRectangle(
        D2D1::RectF(frc.left, frc.top, frc.right, frc.top + 1.0f), brush);

    if (transferring_) {
      const float pct =
          (transfer_total_ > 0)
              ? std::clamp(static_cast<float>(transfer_done_) /
                               static_cast<float>(transfer_total_),
                           0.0f, 1.0f)
              : 0.0f;
      char pct_buf[16]{};
      std::snprintf(pct_buf, sizeof(pct_buf), "%d%%",
                    static_cast<int>(pct * 100.0f));
      const std::string line =
          std::string(transfer_is_upload_ ? "Uploading " : "Downloading ") +
          transfer_name_ + "  (" + ssh::sftp_format_size(transfer_done_) +
          (transfer_total_ > 0
               ? " / " + ssh::sftp_format_size(transfer_total_) + " · " +
                     pct_buf
               : "") +
          ")";
      const std::wstring wl = utf8_to_wide(line);

      const D2D1_RECT_F can_rc =
          D2D1::RectF(x1 - 54.0f, frc.top + 6.0f, x1, frc.top + 26.0f);
      const int cid = add_hit(can_rc, HitKind::TransferCancel);
      brush->SetColor(
          D2D1::ColorF(0.95f, 0.35f, 0.35f, is_hovered(cid) ? 0.30f : 0.16f));
      target->FillRoundedRectangle(D2D1::RoundedRect(can_rc, 4.0f, 4.0f),
                                   brush);
      brush->SetColor(D2D1::ColorF(1.0f, 0.72f, 0.70f, 1.0f));
      draw_centered(L"Cancel", fonts.sub, can_rc);

      brush->SetColor(to_d2d(config.colors.foreground));
      target->DrawTextW(
          wl.c_str(), static_cast<UINT32>(wl.size()), fonts.sub,
          D2D1::RectF(x0, frc.top + 4.0f, can_rc.left - 8.0f, frc.top + 24.0f),
          brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);

      // Progress bar track + fill
      const D2D1_RECT_F track =
          D2D1::RectF(x0, frc.bottom - 12.0f, x1, frc.bottom - 6.0f);
      brush->SetColor(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.10f));
      target->FillRoundedRectangle(D2D1::RoundedRect(track, 3.0f, 3.0f), brush);
      if (pct > 0.001f) {
        const D2D1_RECT_F fill = D2D1::RectF(
            track.left, track.top,
            track.left + (track.right - track.left) * pct, track.bottom);
        brush->SetColor(to_d2d(config.colors.accent));
        target->FillRoundedRectangle(D2D1::RoundedRect(fill, 3.0f, 3.0f),
                                     brush);
      }
    } else {
      const std::string count_str =
          std::to_string(visible_indices_.size()) +
          (visible_indices_.size() == 1 ? " item" : " items");
      const std::wstring wc = utf8_to_wide(count_str);
      brush->SetColor(to_d2d(config.colors.tab_inactive_fg));
      target->DrawTextW(wc.c_str(), static_cast<UINT32>(wc.size()), fonts.sub,
                        D2D1::RectF(x0, frc.top, x0 + 78.0f, frc.bottom),
                        brush);

      if (!status_text_.empty()) {
        float alpha = 1.0f;
        if (status_auto_fade_ && !status_is_error_) {
          constexpr uint64_t kHoldMs = 2600;
          constexpr uint64_t kFadeMs = 800;
          const uint64_t elapsed = GetTickCount64() - status_set_tick_;
          if (elapsed >= kHoldMs + kFadeMs) {
            status_text_.clear();
            status_auto_fade_ = false;
            alpha = 0.0f;
          } else if (elapsed > kHoldMs) {
            alpha = 1.0f - static_cast<float>(elapsed - kHoldMs) /
                               static_cast<float>(kFadeMs);
          }
        }
        if (alpha > 0.01f && !status_text_.empty()) {
          const std::wstring ws = utf8_to_wide(status_text_);
          brush->SetColor(status_is_error_
                              ? D2D1::ColorF(1.0f, 0.50f, 0.46f, alpha)
                              : D2D1::ColorF(0.32f, 0.80f, 0.46f, alpha));
          target->DrawTextW(ws.c_str(), static_cast<UINT32>(ws.size()),
                            fonts.sub,
                            D2D1::RectF(x0 + 82.0f, frc.top, x1, frc.bottom),
                            brush, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        }
      }
    }
  }

  target->PopAxisAlignedClip();
}

bool SftpView::is_over_col_divider(float x, float y) const noexcept {
  for (const auto &h : hits_) {
    if (h.kind == HitKind::ColDivider && pt_in_rect(h.rc, x, y)) {
      return true;
    }
  }
  return false;
}

bool SftpView::on_mouse_move(float x, float y) {
  if (drag_col_idx_ >= 0) {
    const float dx = x - drag_start_x_;
    if (drag_col_idx_ == 0) {
      // Divider between Name | Size: moving left widens Size (narrows Name)
      col_size_w_ = std::clamp(drag_start_size_w_ - dx, 44.0f, 150.0f);
    } else if (drag_col_idx_ == 1) {
      // Divider between Size | Owner: keep total (Size + Owner) constant when
      // possible, or grow Owner
      const float new_owner =
          std::clamp(drag_start_owner_w_ - dx, 56.0f, 280.0f);
      const float actual_delta = drag_start_owner_w_ - new_owner;
      col_owner_w_ = new_owner;
      col_size_w_ =
          std::clamp(drag_start_size_w_ + actual_delta, 44.0f, 150.0f);
    } else if (drag_col_idx_ == 2) {
      // Divider between Owner | Perms
      const float new_perms =
          std::clamp(drag_start_perms_w_ - dx, 56.0f, 140.0f);
      const float actual_delta = drag_start_perms_w_ - new_perms;
      col_perms_w_ = new_perms;
      col_owner_w_ =
          std::clamp(drag_start_owner_w_ + actual_delta, 56.0f, 280.0f);
    } else if (drag_col_idx_ == 3) {
      // Divider between Perms | Modified
      const float new_mtime =
          std::clamp(drag_start_mtime_w_ - dx, 72.0f, 180.0f);
      const float actual_delta = drag_start_mtime_w_ - new_mtime;
      col_mtime_w_ = new_mtime;
      col_perms_w_ =
          std::clamp(drag_start_perms_w_ + actual_delta, 56.0f, 140.0f);
    }
    return true;
  }

  int new_hit = -1;
  int new_row = -1;
  for (size_t i = 0; i < hits_.size(); ++i) {
    if (pt_in_rect(hits_[i].rc, x, y)) {
      if (new_hit < 0)
        new_hit = static_cast<int>(i);
      if (hits_[i].kind == HitKind::Row ||
          hits_[i].kind == HitKind::RowDownload ||
          hits_[i].kind == HitKind::RowRename ||
          hits_[i].kind == HitKind::RowDelete) {
        new_row = hits_[i].index;
      }
    }
  }
  if (new_hit != hover_idx_ || new_row != hover_row_) {
    hover_idx_ = new_hit;
    hover_row_ = new_row;
    return true;
  }
  return false;
}

bool SftpView::on_mouse_wheel(int wheel_delta) {
  if (max_scroll_y_ <= 0.0f)
    return false;
  const float next =
      std::clamp(scroll_y_ - (static_cast<float>(wheel_delta) / 120.0f) * 60.0f,
                 0.0f, max_scroll_y_);
  if (std::abs(next - scroll_y_) > 0.1f) {
    scroll_y_ = next;
    return true;
  }
  return false;
}

void SftpView::start_rename_prompt(const std::string &name, bool is_dir) {
  prompt_kind_ = InlinePrompt::Rename;
  prompt_target_name_ = name;
  prompt_target_is_dir_ = is_dir;
  prompt_input_ = name;
  focus_ = TextFocus::Prompt;
}

void SftpView::start_delete_prompt(const std::string &name, bool is_dir) {
  focus_ = TextFocus::None;
  prompt_kind_ = InlinePrompt::DeleteConfirm;
  prompt_target_name_ = name;
  prompt_target_is_dir_ = is_dir;
}

std::optional<SftpContextTarget>
SftpView::hit_test_row_for_context(float x, float y) {
  if (!pt_in_rect(last_bounds_, x, y))
    return std::nullopt;
  for (const auto &h : hits_) {
    if (!pt_in_rect(h.rc, x, y))
      continue;
    if (h.kind == HitKind::Row || h.kind == HitKind::RowDownload ||
        h.kind == HitKind::RowRename || h.kind == HitKind::RowDelete) {
      if (h.index >= 0 &&
          static_cast<size_t>(h.index) < visible_indices_.size()) {
        focus_ = TextFocus::None;
        selected_vis_ = h.index;
        const auto &e =
            all_entries_[visible_indices_[static_cast<size_t>(h.index)]];
        SftpContextTarget tgt;
        tgt.remote_path = ssh::sftp_join_remote_path(current_path_, e.name);
        tgt.name = e.name;
        tgt.is_dir = e.is_dir;
        tgt.navigable = e.navigable();
        return tgt;
      }
    }
  }
  return std::nullopt;
}

bool SftpView::on_mouse_down(float x, float y, bool is_double_click) {
  if (!pt_in_rect(last_bounds_, x, y)) {
    if (focus_ != TextFocus::None) {
      focus_ = TextFocus::None;
      return true;
    }
    return false;
  }

  // Check hits in order (action buttons are registered before Row so they take
  // precedence!)
  for (const auto &h : hits_) {
    if (!pt_in_rect(h.rc, x, y))
      continue;

    switch (h.kind) {
    case HitKind::CloseBtn:
      focus_ = TextFocus::None;
      if (cb_.on_close)
        cb_.on_close();
      return true;
    case HitKind::UpBtn:
      focus_ = TextFocus::None;
      if (cb_.on_navigate) {
        loading_ = true;
        cb_.on_navigate(ssh::sftp_parent_remote_path(current_path_));
      }
      return true;
    case HitKind::RefreshBtn:
      focus_ = TextFocus::None;
      if (cb_.on_navigate) {
        loading_ = true;
        cb_.on_navigate(current_path_);
      }
      return true;
    case HitKind::PathInput:
      path_edit_ = current_path_;
      focus_ = TextFocus::Path;
      return true;
    case HitKind::FilterInput:
      focus_ = TextFocus::Filter;
      return true;
    case HitKind::UploadBtn:
      focus_ = TextFocus::None;
      if (cb_.on_upload_pick)
        cb_.on_upload_pick(current_path_);
      return true;
    case HitKind::MkdirBtn:
      prompt_kind_ = InlinePrompt::Mkdir;
      prompt_input_.clear();
      focus_ = TextFocus::Prompt;
      return true;
    case HitKind::HiddenToggle:
      focus_ = TextFocus::None;
      show_hidden_ = !show_hidden_;
      rebuild_filtered();
      return true;
    case HitKind::PromptInput:
      focus_ = TextFocus::Prompt;
      return true;
    case HitKind::PromptConfirm:
      execute_prompt_confirm();
      return true;
    case HitKind::PromptCancel:
      prompt_kind_ = InlinePrompt::None;
      prompt_input_.clear();
      focus_ = TextFocus::None;
      return true;
    case HitKind::TransferCancel:
      if (cb_.on_cancel_transfer)
        cb_.on_cancel_transfer();
      return true;
    case HitKind::JumpTargetBtn:
      prompt_kind_ = InlinePrompt::JumpTarget;
      prompt_input_ = !active_jump_target_.empty() ? active_jump_target_
                                                   : detected_jump_target_;
      focus_ = TextFocus::Prompt;
      return true;
    case HitKind::JumpResetBtn:
      focus_ = TextFocus::None;
      prompt_kind_ = InlinePrompt::None;
      loading_ = true;
      set_status("Switching SFTP back to direct host...", false, false);
      if (cb_.on_set_jump_target)
        cb_.on_set_jump_target("");
      return true;
    case HitKind::JumpToDetectedBtn:
      focus_ = TextFocus::None;
      prompt_kind_ = InlinePrompt::None;
      if (!detected_jump_target_.empty()) {
        loading_ = true;
        set_status("Hopping SFTP to " + detected_jump_target_ + "...", false, false);
        if (cb_.on_set_jump_target)
          cb_.on_set_jump_target(detected_jump_target_);
      }
      return true;
    case HitKind::ColDivider:
      focus_ = TextFocus::None;
      if (is_double_click) {
        // Double-click any column divider to reset column widths to crisp
        // defaults
        col_size_w_ = 64.0f;
        col_owner_w_ = 132.0f;
        col_perms_w_ = 82.0f;
        col_mtime_w_ = 108.0f;
        drag_col_idx_ = -1;
      } else {
        drag_col_idx_ = h.index;
        drag_start_x_ = x;
        drag_start_size_w_ = col_size_w_;
        drag_start_owner_w_ = col_owner_w_;
        drag_start_perms_w_ = col_perms_w_;
        drag_start_mtime_w_ = col_mtime_w_;
      }
      return true;
    case HitKind::RowDownload:
      focus_ = TextFocus::None;
      if (h.index >= 0 &&
          static_cast<size_t>(h.index) < visible_indices_.size()) {
        const auto &e =
            all_entries_[visible_indices_[static_cast<size_t>(h.index)]];
        if (!e.navigable() && cb_.on_download) {
          cb_.on_download(ssh::sftp_join_remote_path(current_path_, e.name),
                          e.name);
        }
      }
      return true;
    case HitKind::RowRename:
      if (h.index >= 0 &&
          static_cast<size_t>(h.index) < visible_indices_.size()) {
        const auto &e =
            all_entries_[visible_indices_[static_cast<size_t>(h.index)]];
        prompt_kind_ = InlinePrompt::Rename;
        prompt_target_name_ = e.name;
        prompt_target_is_dir_ = e.is_dir;
        prompt_input_ = e.name;
        focus_ = TextFocus::Prompt;
      }
      return true;
    case HitKind::RowDelete:
      focus_ = TextFocus::None;
      if (h.index >= 0 &&
          static_cast<size_t>(h.index) < visible_indices_.size()) {
        const auto &e =
            all_entries_[visible_indices_[static_cast<size_t>(h.index)]];
        prompt_kind_ = InlinePrompt::DeleteConfirm;
        prompt_target_name_ = e.name;
        prompt_target_is_dir_ = e.is_dir;
      }
      return true;
    case HitKind::Row:
      focus_ = TextFocus::None;
      selected_vis_ = h.index;
      if (is_double_click && h.index >= 0 &&
          static_cast<size_t>(h.index) < visible_indices_.size()) {
        const auto &e =
            all_entries_[visible_indices_[static_cast<size_t>(h.index)]];
        if (e.navigable()) {
          if (cb_.on_navigate) {
            loading_ = true;
            cb_.on_navigate(ssh::sftp_join_remote_path(current_path_, e.name));
          }
        } else {
          if (cb_.on_download) {
            cb_.on_download(ssh::sftp_join_remote_path(current_path_, e.name),
                            e.name);
          }
        }
      }
      return true;
    }
  }

  focus_ = TextFocus::None;
  return true;
}

bool SftpView::on_key_down(WPARAM vk) {
  if (focus_ == TextFocus::None) {
    if (prompt_kind_ == InlinePrompt::DeleteConfirm && vk == VK_ESCAPE) {
      prompt_kind_ = InlinePrompt::None;
      return true;
    }
    return false;
  }

  if (vk == VK_RETURN) {
    commit_text_focus();
    return true;
  }
  if (vk == VK_ESCAPE) {
    if (focus_ == TextFocus::Prompt) {
      prompt_kind_ = InlinePrompt::None;
      prompt_input_.clear();
    } else if (focus_ == TextFocus::Path) {
      path_edit_ = current_path_;
    }
    focus_ = TextFocus::None;
    return true;
  }
  if (vk == VK_BACK) {
    if (auto *buf = active_text_buf(); buf && !buf->empty()) {
      pop_utf8_char(*buf);
      if (focus_ == TextFocus::Filter)
        rebuild_filtered();
      return true;
    }
    return true;
  }
  return false;
}

bool SftpView::on_char(wchar_t ch) {
  if (focus_ == TextFocus::None)
    return false;
  if (ch < 0x20 || ch == 0x7F)
    return true;
  if (auto *buf = active_text_buf()) {
    if (buf->size() < 512) {
      append_utf8_wchar(*buf, ch);
      if (focus_ == TextFocus::Filter)
        rebuild_filtered();
    }
    return true;
  }
  return false;
}

} // namespace zt::ui
