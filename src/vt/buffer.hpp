#pragma once

#include "core/types.hpp"

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace zt {

struct SelectionPoint {
    int line = 0; // 0 = oldest scrollback line, scrollback_size()..+rows-1 = viewport
    int col = 0;

    constexpr bool operator==(const SelectionPoint&) const = default;
    constexpr auto operator<=>(const SelectionPoint&) const = default;
};

struct Selection {
    bool active = false;
    SelectionPoint anchor{};
    SelectionPoint end{};

    [[nodiscard]] std::pair<SelectionPoint, SelectionPoint> ordered() const noexcept {
        return (anchor <= end) ? std::make_pair(anchor, end) : std::make_pair(end, anchor);
    }
};

struct SavedCursor {
    int row = 0;
    int col = 0;
    uint32_t fg = PackedColor::kDefault;
    uint32_t bg = PackedColor::kDefault;
    uint16_t attrs = CellAttr::None;
    bool pending_wrap = false;
    bool origin_mode = false;
    bool auto_wrap = true;
};

struct TerminalModes {
    bool app_cursor_keys = false;     // DECCKM (?1)
    bool origin_mode = false;         // DECOM (?6)
    bool auto_wrap = true;            // DECAWM (?7)
    bool cursor_visible = true;       // DECTCEM (?25)
    bool alt_screen = false;          // ?1049 / ?47
    bool bracketed_paste = false;     // ?2004
    bool focus_reporting = false;     // ?1004
    bool mouse_sgr = false;           // ?1006
    bool alt_scroll_mode = true;      // ?1007 (Alternate Scroll: mouse wheel -> Up/Down in alt screen)
    bool insert_mode = false;         // IRM (4)
    bool newline_mode = false;        // LNM (20)
    MouseTracking mouse_tracking = MouseTracking::None;
};

class TerminalBuffer {
public:
    TerminalBuffer(int cols = 120, int rows = 34, int max_scrollback = 10000);

    void resize(int new_cols, int new_rows);
    void reset(bool full = true);

    // Character & cursor mutations (called by VtParser)
    void put_char(uint32_t cp);
    void line_feed();
    void reverse_index();
    void carriage_return();
    void backspace();
    void tab(int count = 1);
    void back_tab(int count = 1);
    void set_tab_stop();
    void clear_tab_stop(int mode);

    void move_cursor(int row, int col);
    void move_cursor_rel(int drow, int dcol);
    void set_scroll_region(int top, int bottom);

    void erase_display(int mode);
    void erase_line(int mode);
    void erase_chars(int count);
    void insert_chars(int count);
    void delete_chars(int count);
    void insert_lines(int count);
    void delete_lines(int count);
    void scroll_up(int count);
    void scroll_down(int count);

    void save_cursor();
    void restore_cursor();
    void enter_alt_screen(bool save_cursor_state = true);
    void leave_alt_screen(bool restore_cursor_state = true);

    // SGR pen state
    void reset_pen() noexcept;
    void set_fg(uint32_t packed) noexcept { pen_fg_ = packed; }
    void set_bg(uint32_t packed) noexcept { pen_bg_ = packed; }
    void set_attr(uint16_t mask, bool enabled) noexcept {
        if (enabled) pen_attrs_ |= mask;
        else pen_attrs_ &= static_cast<uint16_t>(~mask);
    }

    // Modes & metadata
    TerminalModes& modes() noexcept { return modes_; }
    const TerminalModes& modes() const noexcept { return modes_; }

    void set_cursor_style(CursorStyle style) noexcept {
        cursor_style_ = style;
        mark_row_dirty(cursor_row_);
    }
    [[nodiscard]] CursorStyle cursor_style() const noexcept { return cursor_style_; }

    void set_title(std::string_view title);
    [[nodiscard]] const std::string& title() const noexcept { return title_; }

    // Scrollback viewport offset (0 = live bottom, >0 = scrolled up N lines)
    void scroll_viewport(int delta_lines);
    void set_viewport_offset(int offset) noexcept;
    void reset_viewport_scroll() noexcept;
    [[nodiscard]] int viewport_offset() const noexcept { return viewport_offset_; }
    [[nodiscard]] int scrollback_count() const noexcept { return sb_count_; }

    // Selection
    [[nodiscard]] int view_row_to_abs_line(int view_row) const noexcept;
    [[nodiscard]] int cursor_abs_line() const noexcept { return (modes_.alt_screen ? 0 : sb_count_) + cursor_row_; }
    void clear_inverse_in_abs_range(int abs_start, int abs_end) noexcept;
    void clear_selection();
    void start_selection(int view_row, int col);
    void start_selection_abs(int abs_line, int col);
    void update_selection(int view_row, int col);
    void extend_selection(int view_row, int col);
    void select_word_at(int view_row, int col);
    void select_line_at(int view_row);
    [[nodiscard]] bool is_cell_selected(int view_row, int col) const noexcept;
    [[nodiscard]] std::string selected_text() const;
    [[nodiscard]] const Selection& selection() const noexcept { return selection_; }

    // Read access for renderer & tests
    [[nodiscard]] int cols() const noexcept { return cols_; }
    [[nodiscard]] int rows() const noexcept { return rows_; }
    [[nodiscard]] int cursor_row() const noexcept { return cursor_row_; }
    [[nodiscard]] int cursor_col() const noexcept { return cursor_col_; }
    [[nodiscard]] int scroll_top() const noexcept { return scroll_top_; }
    [[nodiscard]] int scroll_bottom() const noexcept { return scroll_bottom_; }

    // Returns row slice taking viewport_offset() into account (0 <= view_row < rows)
    [[nodiscard]] std::span<const Cell> visible_row(int view_row) const noexcept;
    // Direct active screen row (ignoring viewport scrollback offset)
    [[nodiscard]] std::span<const Cell> screen_row(int row) const noexcept;
    [[nodiscard]] const Cell& cell_at(int row, int col) const noexcept;

    // Dirty tracking
    void mark_all_dirty() noexcept;
    void mark_row_dirty(int row) noexcept;
    [[nodiscard]] bool is_row_dirty(int row) const noexcept;
    [[nodiscard]] bool any_dirty() const noexcept { return any_dirty_; }
    void clear_dirty() noexcept;
    [[nodiscard]] uint64_t generation() const noexcept { return generation_; }

    // Callbacks (title change, bell, clipboard OSC 52, VT responses)
    std::function<void(std::string_view)> on_title_changed;
    std::function<void()> on_bell;
    std::function<void(std::string_view)> on_clipboard_write;

private:
    struct ScrollbackLine {
        std::vector<Cell> cells;
        bool wrapped = false;
    };

    [[nodiscard]] Cell blank_cell() const noexcept {
        return Cell{' ', PackedColor::kDefault, pen_bg_, CellAttr::None, 0};
    }

    [[nodiscard]] Cell* mutable_row(int row) noexcept {
        return cells_.data() + static_cast<size_t>(row) * static_cast<size_t>(cols_);
    }

    void push_scrollback_row(int row);
    void clear_row_range(int row, int col_start, int col_end);
    void reset_tab_stops();
    [[nodiscard]] const ScrollbackLine& scrollback_at(int logical_idx) const noexcept;
    [[nodiscard]] std::span<const Cell> line_by_abs_index(int abs_line, bool* wrapped_out = nullptr) const noexcept;

    int cols_ = 120;
    int rows_ = 34;
    int max_scrollback_ = 10000;

    std::vector<Cell> cells_;
    std::vector<bool> row_wrapped_;

    // Alternate screen backup
    std::vector<Cell> saved_main_cells_;
    std::vector<bool> saved_main_wrapped_;
    int saved_main_cols_ = 0;
    int saved_main_rows_ = 0;

    // Scrollback ring buffer
    std::vector<ScrollbackLine> sb_ring_;
    int sb_head_ = 0;  // Next write index
    int sb_count_ = 0; // Valid lines currently stored

    int cursor_row_ = 0;
    int cursor_col_ = 0;
    bool pending_wrap_ = false;

    int scroll_top_ = 0;
    int scroll_bottom_ = 33;

    uint32_t pen_fg_ = PackedColor::kDefault;
    uint32_t pen_bg_ = PackedColor::kDefault;
    uint16_t pen_attrs_ = CellAttr::None;

    SavedCursor saved_cursor_main_{};
    SavedCursor saved_cursor_alt_{};
    TerminalModes modes_{};
    CursorStyle cursor_style_ = CursorStyle::Block;
    std::vector<bool> tab_stops_;

    int viewport_offset_ = 0;
    Selection selection_{};
    std::string title_;

    std::vector<uint64_t> dirty_bits_;
    bool any_dirty_ = true;
    uint64_t generation_ = 1;
};

} // namespace zt
