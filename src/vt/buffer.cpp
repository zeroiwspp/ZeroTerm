#include "vt/buffer.hpp"
#include "core/utf8.hpp"

#include <algorithm>
#include <cstring>

namespace zt {

TerminalBuffer::TerminalBuffer(int cols, int rows, int max_scrollback)
    : cols_(std::max(1, cols)),
      rows_(std::max(1, rows)),
      max_scrollback_(std::max(0, max_scrollback)) {
    cells_.assign(static_cast<size_t>(cols_) * static_cast<size_t>(rows_), Cell{});
    row_wrapped_.assign(static_cast<size_t>(rows_), false);
    if (max_scrollback_ > 0) {
        sb_ring_.resize(static_cast<size_t>(max_scrollback_));
    }
    scroll_top_ = 0;
    scroll_bottom_ = rows_ - 1;
    dirty_bits_.assign(static_cast<size_t>((rows_ + 63) / 64), ~0ULL);
    reset_tab_stops();
    mark_all_dirty();
}

void TerminalBuffer::reset_tab_stops() {
    tab_stops_.assign(static_cast<size_t>(cols_), false);
    for (int c = 8; c < cols_; c += 8) {
        tab_stops_[static_cast<size_t>(c)] = true;
    }
}

void TerminalBuffer::reset(bool full) {
    if (modes_.alt_screen) {
        leave_alt_screen(false);
    }
    std::fill(cells_.begin(), cells_.end(), Cell{});
    std::fill(row_wrapped_.begin(), row_wrapped_.end(), false);
    cursor_row_ = 0;
    cursor_col_ = 0;
    pending_wrap_ = false;
    scroll_top_ = 0;
    scroll_bottom_ = rows_ - 1;
    reset_pen();
    modes_ = TerminalModes{};
    cursor_style_ = CursorStyle::Block;
    saved_cursor_main_ = SavedCursor{};
    saved_cursor_alt_ = SavedCursor{};
    reset_tab_stops();
    viewport_offset_ = 0;
    selection_.active = false;
    if (full) {
        sb_head_ = 0;
        sb_count_ = 0;
    }
    mark_all_dirty();
}

namespace {

bool is_default_blank_cell(const Cell& c) noexcept {
    return c.codepoint == ' ' &&
           c.fg == PackedColor::kDefault &&
           c.bg == PackedColor::kDefault &&
           c.attrs == CellAttr::None;
}

} // namespace

void TerminalBuffer::resize(int new_cols, int new_rows) {
    new_cols = std::max(1, new_cols);
    new_rows = std::max(1, new_rows);
    if (new_cols == cols_ && new_rows == rows_) {
        return;
    }

    // Alternate screen (vim/htop/less) is full-screen TUI owned by the remote app: no reflow.
    if (modes_.alt_screen) {
        std::vector<Cell> next_cells(static_cast<size_t>(new_cols) * static_cast<size_t>(new_rows), Cell{});
        std::vector<bool> next_wrapped(static_cast<size_t>(new_rows), false);
        const int copy_rows = std::min(rows_, new_rows);
        const int copy_cols = std::min(cols_, new_cols);
        for (int r = 0; r < copy_rows; ++r) {
            const Cell* src = cells_.data() + static_cast<size_t>(r) * static_cast<size_t>(cols_);
            Cell* dst = next_cells.data() + static_cast<size_t>(r) * static_cast<size_t>(new_cols);
            std::memcpy(dst, src, static_cast<size_t>(copy_cols) * sizeof(Cell));
            next_wrapped[static_cast<size_t>(r)] = row_wrapped_[static_cast<size_t>(r)];
        }
        cols_ = new_cols;
        rows_ = new_rows;
        cells_ = std::move(next_cells);
        row_wrapped_ = std::move(next_wrapped);
        cursor_row_ = std::clamp(cursor_row_, 0, rows_ - 1);
        cursor_col_ = std::clamp(cursor_col_, 0, cols_ - 1);
        pending_wrap_ = false;
        scroll_top_ = 0;
        scroll_bottom_ = rows_ - 1;
        selection_.active = false;
        dirty_bits_.assign(static_cast<size_t>((rows_ + 63) / 64), ~0ULL);
        reset_tab_stops();
        mark_all_dirty();
        return;
    }

    // Main screen: full lossless soft-reflow across scrollback + active viewport!
    // 1. Find the last occupied row on the active screen (at least cursor_row_).
    int last_used_row = std::clamp(cursor_row_, 0, rows_ - 1);
    for (int r = rows_ - 1; r > last_used_row; --r) {
        const auto row_span = screen_row(r);
        bool any_non_blank = false;
        for (const Cell& c : row_span) {
            if (!is_default_blank_cell(c)) {
                any_non_blank = true;
                break;
            }
        }
        if (any_non_blank || row_wrapped_[static_cast<size_t>(r)]) {
            last_used_row = r;
            break;
        }
    }

    const int total_phys = sb_count_ + last_used_row + 1;
    const int cursor_abs_in = sb_count_ + std::clamp(cursor_row_, 0, rows_ - 1);
    const int cursor_col_in = std::clamp(cursor_col_, 0, cols_ - 1);

    // 2. Join wrapped physical rows into logical lines and re-wrap to new_cols.
    std::vector<ScrollbackLine> reflowed;
    reflowed.reserve(static_cast<size_t>(total_phys) + 16);

    int new_cursor_abs = 0;
    int new_cursor_col = 0;
    bool cursor_mapped = false;

    std::vector<Cell> logical;
    int p = 0;
    while (p < total_phys) {
        logical.clear();
        bool cursor_in_this_logical = false;
        int cursor_linear = 0;

        while (p < total_phys) {
            bool wrapped = false;
            const std::span<const Cell> row_cells = line_by_abs_index(p, &wrapped);
            const bool is_last_of_logical = !wrapped || (p + 1 >= total_phys);

            if (p == cursor_abs_in) {
                cursor_in_this_logical = true;
                cursor_linear = static_cast<int>(logical.size()) + cursor_col_in;
            }

            size_t copy_len = row_cells.size();
            if (is_last_of_logical) {
                while (copy_len > 0 && is_default_blank_cell(row_cells[copy_len - 1])) {
                    --copy_len;
                }
            } else if (copy_len > 0 && is_default_blank_cell(row_cells[copy_len - 1])) {
                // Strip the 1-cell padding space placed before a wrapped wide char on the next row
                bool next_w = false;
                const auto next_row = line_by_abs_index(p + 1, &next_w);
                if (!next_row.empty() && (next_row[0].attrs & CellAttr::WideLead)) {
                    --copy_len;
                }
            }

            if (copy_len > 0) {
                logical.insert(logical.end(), row_cells.begin(), row_cells.begin() + static_cast<ptrdiff_t>(copy_len));
            }
            ++p;
            if (is_last_of_logical) break;
        }

        // Re-wrap `logical` into physical rows of width `new_cols`
        if (logical.empty()) {
            ScrollbackLine empty_line;
            empty_line.cells.assign(static_cast<size_t>(new_cols), Cell{});
            empty_line.wrapped = false;
            if (cursor_in_this_logical) {
                new_cursor_abs = static_cast<int>(reflowed.size());
                new_cursor_col = std::clamp(cursor_linear, 0, new_cols - 1);
                cursor_mapped = true;
            }
            reflowed.push_back(std::move(empty_line));
            continue;
        }

        size_t i = 0;
        int last_emitted_used = 0;
        while (i < logical.size()) {
            ScrollbackLine line;
            line.cells.reserve(static_cast<size_t>(new_cols));
            const int cur_row_idx = static_cast<int>(reflowed.size());

            while (i < logical.size() && static_cast<int>(line.cells.size()) < new_cols) {
                const Cell& c = logical[i];
                if ((c.attrs & CellAttr::WideLead) != 0) {
                    if (static_cast<int>(line.cells.size()) + 2 > new_cols) {
                        if (!line.cells.empty()) break; // Wrap whole wide glyph onto next row
                        // Pathological 1-column terminal: emit single narrow placeholder to guarantee progress
                        if (cursor_in_this_logical && static_cast<int>(i) == cursor_linear) {
                            new_cursor_abs = cur_row_idx;
                            new_cursor_col = 0;
                            cursor_mapped = true;
                        }
                        line.cells.push_back(c);
                        ++i;
                        if (i < logical.size() && (logical[i].attrs & CellAttr::WideTrail) != 0) ++i;
                        break;
                    }
                    if (cursor_in_this_logical &&
                        (static_cast<int>(i) == cursor_linear || static_cast<int>(i + 1) == cursor_linear)) {
                        new_cursor_abs = cur_row_idx;
                        new_cursor_col = static_cast<int>(line.cells.size());
                        cursor_mapped = true;
                    }
                    line.cells.push_back(c);
                    ++i;
                    if (i < logical.size() && (logical[i].attrs & CellAttr::WideTrail) != 0) {
                        line.cells.push_back(logical[i]);
                        ++i;
                    }
                } else {
                    if (cursor_in_this_logical && static_cast<int>(i) == cursor_linear) {
                        new_cursor_abs = cur_row_idx;
                        new_cursor_col = static_cast<int>(line.cells.size());
                        cursor_mapped = true;
                    }
                    line.cells.push_back(c);
                    ++i;
                }
            }

            last_emitted_used = static_cast<int>(line.cells.size());
            line.wrapped = (i < logical.size());
            if (static_cast<int>(line.cells.size()) < new_cols) {
                line.cells.resize(static_cast<size_t>(new_cols), Cell{});
            }
            reflowed.push_back(std::move(line));
        }

        if (cursor_in_this_logical && !cursor_mapped) {
            const int extra = cursor_linear - static_cast<int>(logical.size());
            new_cursor_abs = static_cast<int>(reflowed.size()) - 1;
            new_cursor_col = std::clamp(last_emitted_used + std::max(0, extra), 0, new_cols - 1);
            cursor_mapped = true;
        }
    }

    if (reflowed.empty()) {
        ScrollbackLine blank;
        blank.cells.assign(static_cast<size_t>(new_cols), Cell{});
        reflowed.push_back(std::move(blank));
    }
    if (!cursor_mapped) {
        new_cursor_abs = static_cast<int>(reflowed.size()) - 1;
        new_cursor_col = 0;
    }

    // 3. Partition reflowed lines back into scrollback ring + active screen (keeping cursor visible).
    const int total_out = static_cast<int>(reflowed.size());
    int screen_start = std::max(0, total_out - new_rows);
    if (new_cursor_abs < screen_start) {
        screen_start = new_cursor_abs;
    } else if (new_cursor_abs >= screen_start + new_rows) {
        screen_start = new_cursor_abs - new_rows + 1;
    }
    screen_start = std::clamp(screen_start, 0, std::max(0, total_out - 1));

    // Rebuild scrollback ring cleanly
    sb_head_ = 0;
    sb_count_ = 0;
    if (max_scrollback_ > 0 && screen_start > 0) {
        const int sb_begin = std::max(0, screen_start - max_scrollback_);
        for (int idx = sb_begin; idx < screen_start; ++idx) {
            sb_ring_[static_cast<size_t>(sb_head_)] = std::move(reflowed[static_cast<size_t>(idx)]);
            sb_head_ = (sb_head_ + 1) % max_scrollback_;
            ++sb_count_;
        }
    }

    // Populate active screen grid
    std::vector<Cell> next_cells(static_cast<size_t>(new_cols) * static_cast<size_t>(new_rows), Cell{});
    std::vector<bool> next_wrapped(static_cast<size_t>(new_rows), false);
    const int screen_lines = std::min(new_rows, total_out - screen_start);
    for (int r = 0; r < screen_lines; ++r) {
        const auto& src = reflowed[static_cast<size_t>(screen_start + r)];
        Cell* dst = next_cells.data() + static_cast<size_t>(r) * static_cast<size_t>(new_cols);
        const size_t n = std::min(src.cells.size(), static_cast<size_t>(new_cols));
        std::memcpy(dst, src.cells.data(), n * sizeof(Cell));
        next_wrapped[static_cast<size_t>(r)] = src.wrapped;
    }

    cols_ = new_cols;
    rows_ = new_rows;
    cells_ = std::move(next_cells);
    row_wrapped_ = std::move(next_wrapped);

    cursor_row_ = std::clamp(new_cursor_abs - screen_start, 0, rows_ - 1);
    cursor_col_ = std::clamp(new_cursor_col, 0, cols_ - 1);
    pending_wrap_ = false;
    scroll_top_ = 0;
    scroll_bottom_ = rows_ - 1;
    viewport_offset_ = std::clamp(viewport_offset_, 0, sb_count_);
    selection_.active = false;

    dirty_bits_.assign(static_cast<size_t>((rows_ + 63) / 64), ~0ULL);
    reset_tab_stops();
    mark_all_dirty();
}

void TerminalBuffer::reset_pen() noexcept {
    pen_fg_ = PackedColor::kDefault;
    pen_bg_ = PackedColor::kDefault;
    pen_attrs_ = CellAttr::None;
}

void TerminalBuffer::mark_all_dirty() noexcept {
    std::fill(dirty_bits_.begin(), dirty_bits_.end(), ~0ULL);
    any_dirty_ = true;
    ++generation_;
}

void TerminalBuffer::mark_row_dirty(int row) noexcept {
    if (row < 0 || row >= rows_) return;
    const size_t word = static_cast<size_t>(row) >> 6;
    const uint64_t bit = 1ULL << (static_cast<unsigned>(row) & 63u);
    dirty_bits_[word] |= bit;
    any_dirty_ = true;
    ++generation_;
}

bool TerminalBuffer::is_row_dirty(int row) const noexcept {
    if (row < 0 || row >= rows_) return false;
    const size_t word = static_cast<size_t>(row) >> 6;
    const uint64_t bit = 1ULL << (static_cast<unsigned>(row) & 63u);
    return (dirty_bits_[word] & bit) != 0;
}

void TerminalBuffer::clear_dirty() noexcept {
    std::fill(dirty_bits_.begin(), dirty_bits_.end(), 0ULL);
    any_dirty_ = false;
}

void TerminalBuffer::push_scrollback_row(int row) {
    if (max_scrollback_ <= 0 || modes_.alt_screen) return;
    auto& slot = sb_ring_[static_cast<size_t>(sb_head_)];
    slot.cells.resize(static_cast<size_t>(cols_));
    std::memcpy(slot.cells.data(), mutable_row(row), static_cast<size_t>(cols_) * sizeof(Cell));
    slot.wrapped = row_wrapped_[static_cast<size_t>(row)];

    sb_head_ = (sb_head_ + 1) % max_scrollback_;
    if (sb_count_ < max_scrollback_) {
        ++sb_count_;
    }
    if (viewport_offset_ > 0 && viewport_offset_ < sb_count_) {
        ++viewport_offset_;
    }
}

void TerminalBuffer::clear_row_range(int row, int col_start, int col_end) {
    if (row < 0 || row >= rows_) return;
    col_start = std::clamp(col_start, 0, cols_);
    col_end = std::clamp(col_end, col_start, cols_);
    Cell* r = mutable_row(row);
    const Cell blank = blank_cell();
    for (int c = col_start; c < col_end; ++c) {
        r[c] = blank;
    }
    mark_row_dirty(row);
}

void TerminalBuffer::put_char(uint32_t cp) {
    const uint8_t width = codepoint_width(cp);
    if (width == 0) {
        return; // Combining mark / zero-width ignored in simple fixed-cell grid
    }

    if (pending_wrap_) {
        if (modes_.auto_wrap) {
            row_wrapped_[static_cast<size_t>(cursor_row_)] = true;
            cursor_col_ = 0;
            line_feed();
        }
        pending_wrap_ = false;
    }

    if (width == 2 && cursor_col_ == cols_ - 1) {
        if (modes_.auto_wrap) {
            mutable_row(cursor_row_)[cursor_col_] = blank_cell();
            mark_row_dirty(cursor_row_);
            row_wrapped_[static_cast<size_t>(cursor_row_)] = true;
            cursor_col_ = 0;
            line_feed();
        } else {
            return;
        }
    }

    if (modes_.insert_mode) {
        insert_chars(width);
    }

    Cell* row = mutable_row(cursor_row_);
    // If overwriting half of an existing wide char, clear its partner
    if (row[cursor_col_].attrs & CellAttr::WideTrail) {
        if (cursor_col_ > 0) row[cursor_col_ - 1] = blank_cell();
    } else if (row[cursor_col_].attrs & CellAttr::WideLead) {
        if (cursor_col_ + 1 < cols_) row[cursor_col_ + 1] = blank_cell();
    }

    Cell c{};
    c.codepoint = cp;
    c.fg = pen_fg_;
    c.bg = pen_bg_;
    c.attrs = pen_attrs_;
    if (width == 2) {
        c.attrs |= CellAttr::WideLead;
    }
    row[cursor_col_] = c;

    if (width == 2 && cursor_col_ + 1 < cols_) {
        if (row[cursor_col_ + 1].attrs & CellAttr::WideLead && cursor_col_ + 2 < cols_) {
            row[cursor_col_ + 2] = blank_cell();
        }
        Cell trail{};
        trail.codepoint = ' ';
        trail.fg = pen_fg_;
        trail.bg = pen_bg_;
        trail.attrs = static_cast<uint16_t>(pen_attrs_ | CellAttr::WideTrail);
        row[cursor_col_ + 1] = trail;
    }

    mark_row_dirty(cursor_row_);

    if (cursor_col_ + width >= cols_) {
        if (modes_.auto_wrap) {
            cursor_col_ = cols_ - 1;
            pending_wrap_ = true;
        } else {
            cursor_col_ = cols_ - 1;
        }
    } else {
        cursor_col_ += width;
    }
}

void TerminalBuffer::line_feed() {
    pending_wrap_ = false;
    if (cursor_row_ == scroll_bottom_) {
        scroll_up(1);
    } else if (cursor_row_ < rows_ - 1) {
        mark_row_dirty(cursor_row_);
        ++cursor_row_;
        mark_row_dirty(cursor_row_);
    }
}

void TerminalBuffer::reverse_index() {
    pending_wrap_ = false;
    if (cursor_row_ == scroll_top_) {
        scroll_down(1);
    } else if (cursor_row_ > 0) {
        mark_row_dirty(cursor_row_);
        --cursor_row_;
        mark_row_dirty(cursor_row_);
    }
}

void TerminalBuffer::carriage_return() {
    pending_wrap_ = false;
    if (cursor_col_ != 0) {
        cursor_col_ = 0;
        mark_row_dirty(cursor_row_);
    }
}

void TerminalBuffer::backspace() {
    pending_wrap_ = false;
    if (cursor_col_ > 0) {
        --cursor_col_;
        mark_row_dirty(cursor_row_);
    }
}

void TerminalBuffer::tab(int count) {
    pending_wrap_ = false;
    count = std::max(1, count);
    for (int i = 0; i < count; ++i) {
        int next = cursor_col_ + 1;
        while (next < cols_ - 1 && !tab_stops_[static_cast<size_t>(next)]) {
            ++next;
        }
        cursor_col_ = std::min(next, cols_ - 1);
    }
    mark_row_dirty(cursor_row_);
}

void TerminalBuffer::back_tab(int count) {
    pending_wrap_ = false;
    count = std::max(1, count);
    for (int i = 0; i < count; ++i) {
        int prev = cursor_col_ - 1;
        while (prev > 0 && !tab_stops_[static_cast<size_t>(prev)]) {
            --prev;
        }
        cursor_col_ = std::max(prev, 0);
    }
    mark_row_dirty(cursor_row_);
}

void TerminalBuffer::set_tab_stop() {
    if (cursor_col_ >= 0 && cursor_col_ < cols_) {
        tab_stops_[static_cast<size_t>(cursor_col_)] = true;
    }
}

void TerminalBuffer::clear_tab_stop(int mode) {
    if (mode == 0) {
        if (cursor_col_ >= 0 && cursor_col_ < cols_) {
            tab_stops_[static_cast<size_t>(cursor_col_)] = false;
        }
    } else if (mode == 3) {
        std::fill(tab_stops_.begin(), tab_stops_.end(), false);
    }
}

void TerminalBuffer::move_cursor(int row, int col) {
    mark_row_dirty(cursor_row_);
    pending_wrap_ = false;
    if (modes_.origin_mode) {
        cursor_row_ = std::clamp(scroll_top_ + row, scroll_top_, scroll_bottom_);
    } else {
        cursor_row_ = std::clamp(row, 0, rows_ - 1);
    }
    cursor_col_ = std::clamp(col, 0, cols_ - 1);
    mark_row_dirty(cursor_row_);
}

void TerminalBuffer::move_cursor_rel(int drow, int dcol) {
    mark_row_dirty(cursor_row_);
    pending_wrap_ = false;
    int min_r = modes_.origin_mode ? scroll_top_ : 0;
    int max_r = modes_.origin_mode ? scroll_bottom_ : (rows_ - 1);
    // Respect scroll region bounds when moving vertically inside scroll region
    if (drow < 0 && cursor_row_ >= scroll_top_) {
        min_r = std::max(min_r, scroll_top_);
    } else if (drow > 0 && cursor_row_ <= scroll_bottom_) {
        max_r = std::min(max_r, scroll_bottom_);
    }
    cursor_row_ = std::clamp(cursor_row_ + drow, min_r, max_r);
    cursor_col_ = std::clamp(cursor_col_ + dcol, 0, cols_ - 1);
    mark_row_dirty(cursor_row_);
}

void TerminalBuffer::set_scroll_region(int top, int bottom) {
    top = std::clamp(top, 0, rows_ - 1);
    bottom = (bottom < 0) ? (rows_ - 1) : std::clamp(bottom, 0, rows_ - 1);
    if (top < bottom) {
        scroll_top_ = top;
        scroll_bottom_ = bottom;
    } else {
        scroll_top_ = 0;
        scroll_bottom_ = rows_ - 1;
    }
    move_cursor(0, 0);
}

void TerminalBuffer::scroll_up(int count) {
    if (count <= 0) return;
    const int region_height = scroll_bottom_ - scroll_top_ + 1;
    count = std::min(count, region_height);

    const bool full_top_scroll = (scroll_top_ == 0 && scroll_bottom_ == rows_ - 1);
    if (full_top_scroll && !modes_.alt_screen) {
        for (int i = 0; i < count; ++i) {
            push_scrollback_row(i);
        }
    }

    const int move_rows = region_height - count;
    if (move_rows > 0) {
        std::memmove(
            mutable_row(scroll_top_),
            mutable_row(scroll_top_ + count),
            static_cast<size_t>(move_rows) * static_cast<size_t>(cols_) * sizeof(Cell));
        for (int r = 0; r < move_rows; ++r) {
            row_wrapped_[static_cast<size_t>(scroll_top_ + r)] =
                row_wrapped_[static_cast<size_t>(scroll_top_ + count + r)];
        }
    }

    for (int r = scroll_bottom_ - count + 1; r <= scroll_bottom_; ++r) {
        clear_row_range(r, 0, cols_);
        row_wrapped_[static_cast<size_t>(r)] = false;
    }
    for (int r = scroll_top_; r <= scroll_bottom_; ++r) {
        mark_row_dirty(r);
    }
}

void TerminalBuffer::scroll_down(int count) {
    if (count <= 0) return;
    const int region_height = scroll_bottom_ - scroll_top_ + 1;
    count = std::min(count, region_height);

    const int move_rows = region_height - count;
    if (move_rows > 0) {
        std::memmove(
            mutable_row(scroll_top_ + count),
            mutable_row(scroll_top_),
            static_cast<size_t>(move_rows) * static_cast<size_t>(cols_) * sizeof(Cell));
        for (int r = move_rows - 1; r >= 0; --r) {
            row_wrapped_[static_cast<size_t>(scroll_top_ + count + r)] =
                row_wrapped_[static_cast<size_t>(scroll_top_ + r)];
        }
    }

    for (int r = scroll_top_; r < scroll_top_ + count; ++r) {
        clear_row_range(r, 0, cols_);
        row_wrapped_[static_cast<size_t>(r)] = false;
    }
    for (int r = scroll_top_; r <= scroll_bottom_; ++r) {
        mark_row_dirty(r);
    }
}

void TerminalBuffer::erase_display(int mode) {
    pending_wrap_ = false;
    switch (mode) {
    case 0: // Cursor to end
        clear_row_range(cursor_row_, cursor_col_, cols_);
        row_wrapped_[static_cast<size_t>(cursor_row_)] = false;
        for (int r = cursor_row_ + 1; r < rows_; ++r) {
            clear_row_range(r, 0, cols_);
            row_wrapped_[static_cast<size_t>(r)] = false;
        }
        break;
    case 1: // Beginning to cursor
        for (int r = 0; r < cursor_row_; ++r) {
            clear_row_range(r, 0, cols_);
            row_wrapped_[static_cast<size_t>(r)] = false;
        }
        clear_row_range(cursor_row_, 0, cursor_col_ + 1);
        break;
    case 2: // Entire display
        for (int r = 0; r < rows_; ++r) {
            clear_row_range(r, 0, cols_);
            row_wrapped_[static_cast<size_t>(r)] = false;
        }
        break;
    case 3: // Entire display + scrollback
        sb_head_ = 0;
        sb_count_ = 0;
        viewport_offset_ = 0;
        for (int r = 0; r < rows_; ++r) {
            clear_row_range(r, 0, cols_);
            row_wrapped_[static_cast<size_t>(r)] = false;
        }
        break;
    default:
        break;
    }
}

void TerminalBuffer::erase_line(int mode) {
    pending_wrap_ = false;
    switch (mode) {
    case 0:
        clear_row_range(cursor_row_, cursor_col_, cols_);
        row_wrapped_[static_cast<size_t>(cursor_row_)] = false;
        break;
    case 1:
        clear_row_range(cursor_row_, 0, cursor_col_ + 1);
        break;
    case 2:
        clear_row_range(cursor_row_, 0, cols_);
        row_wrapped_[static_cast<size_t>(cursor_row_)] = false;
        break;
    default:
        break;
    }
}

void TerminalBuffer::erase_chars(int count) {
    pending_wrap_ = false;
    count = std::max(1, count);
    clear_row_range(cursor_row_, cursor_col_, std::min(cols_, cursor_col_ + count));
}

void TerminalBuffer::insert_chars(int count) {
    pending_wrap_ = false;
    count = std::clamp(count, 1, cols_ - cursor_col_);
    Cell* row = mutable_row(cursor_row_);
    const int move_cnt = cols_ - cursor_col_ - count;
    if (move_cnt > 0) {
        std::memmove(row + cursor_col_ + count, row + cursor_col_,
                     static_cast<size_t>(move_cnt) * sizeof(Cell));
    }
    clear_row_range(cursor_row_, cursor_col_, cursor_col_ + count);
}

void TerminalBuffer::delete_chars(int count) {
    pending_wrap_ = false;
    count = std::clamp(count, 1, cols_ - cursor_col_);
    Cell* row = mutable_row(cursor_row_);
    const int move_cnt = cols_ - cursor_col_ - count;
    if (move_cnt > 0) {
        std::memmove(row + cursor_col_, row + cursor_col_ + count,
                     static_cast<size_t>(move_cnt) * sizeof(Cell));
    }
    clear_row_range(cursor_row_, cols_ - count, cols_);
}

void TerminalBuffer::insert_lines(int count) {
    if (cursor_row_ < scroll_top_ || cursor_row_ > scroll_bottom_) return;
    pending_wrap_ = false;
    const int saved_top = scroll_top_;
    scroll_top_ = cursor_row_;
    scroll_down(std::max(1, count));
    scroll_top_ = saved_top;
}

void TerminalBuffer::delete_lines(int count) {
    if (cursor_row_ < scroll_top_ || cursor_row_ > scroll_bottom_) return;
    pending_wrap_ = false;
    const int saved_top = scroll_top_;
    scroll_top_ = cursor_row_;
    scroll_up(std::max(1, count));
    scroll_top_ = saved_top;
}

void TerminalBuffer::save_cursor() {
    auto& dst = modes_.alt_screen ? saved_cursor_alt_ : saved_cursor_main_;
    dst.row = cursor_row_;
    dst.col = cursor_col_;
    dst.fg = pen_fg_;
    dst.bg = pen_bg_;
    dst.attrs = pen_attrs_;
    dst.pending_wrap = pending_wrap_;
    dst.origin_mode = modes_.origin_mode;
    dst.auto_wrap = modes_.auto_wrap;
}

void TerminalBuffer::restore_cursor() {
    const auto& src = modes_.alt_screen ? saved_cursor_alt_ : saved_cursor_main_;
    mark_row_dirty(cursor_row_);
    cursor_row_ = std::clamp(src.row, 0, rows_ - 1);
    cursor_col_ = std::clamp(src.col, 0, cols_ - 1);
    pen_fg_ = src.fg;
    pen_bg_ = src.bg;
    pen_attrs_ = src.attrs;
    pending_wrap_ = src.pending_wrap;
    modes_.origin_mode = src.origin_mode;
    modes_.auto_wrap = src.auto_wrap;
    mark_row_dirty(cursor_row_);
}

void TerminalBuffer::enter_alt_screen(bool save_cursor_state) {
    if (modes_.alt_screen) return;
    if (save_cursor_state) {
        save_cursor();
    }
    saved_main_cells_ = cells_;
    saved_main_wrapped_ = row_wrapped_;
    saved_main_cols_ = cols_;
    saved_main_rows_ = rows_;

    modes_.alt_screen = true;
    viewport_offset_ = 0;
    selection_.active = false;
    std::fill(cells_.begin(), cells_.end(), Cell{});
    std::fill(row_wrapped_.begin(), row_wrapped_.end(), false);
    scroll_top_ = 0;
    scroll_bottom_ = rows_ - 1;
    cursor_row_ = 0;
    cursor_col_ = 0;
    pending_wrap_ = false;
    mark_all_dirty();
}

void TerminalBuffer::leave_alt_screen(bool restore_cursor_state) {
    if (!modes_.alt_screen) return;
    modes_.alt_screen = false;
    selection_.active = false;

    const int target_cols = cols_;
    const int target_rows = rows_;

    if (saved_main_cols_ > 0 && saved_main_rows_ > 0 &&
        saved_main_cells_.size() == static_cast<size_t>(saved_main_cols_) * static_cast<size_t>(saved_main_rows_)) {
        cols_ = saved_main_cols_;
        rows_ = saved_main_rows_;
        cells_ = saved_main_cells_;
        row_wrapped_ = saved_main_wrapped_;
        if (restore_cursor_state) {
            restore_cursor();
        }
        if (cols_ != target_cols || rows_ != target_rows) {
            resize(target_cols, target_rows);
            return;
        }
    } else {
        std::fill(cells_.begin(), cells_.end(), Cell{});
        std::fill(row_wrapped_.begin(), row_wrapped_.end(), false);
        if (restore_cursor_state) {
            restore_cursor();
        }
    }

    scroll_top_ = 0;
    scroll_bottom_ = rows_ - 1;
    mark_all_dirty();
}

void TerminalBuffer::set_title(std::string_view title) {
    if (title_ != title) {
        title_.assign(title);
        if (on_title_changed) {
            on_title_changed(title_);
        }
    }
}

void TerminalBuffer::scroll_viewport(int delta_lines) {
    if (modes_.alt_screen) return;
    set_viewport_offset(viewport_offset_ + delta_lines);
}

void TerminalBuffer::set_viewport_offset(int offset) noexcept {
    if (modes_.alt_screen) return;
    const int next = std::clamp(offset, 0, sb_count_);
    if (next != viewport_offset_) {
        viewport_offset_ = next;
        mark_all_dirty();
    }
}

void TerminalBuffer::reset_viewport_scroll() noexcept {
    if (viewport_offset_ != 0) {
        viewport_offset_ = 0;
        mark_all_dirty();
    }
}

const TerminalBuffer::ScrollbackLine& TerminalBuffer::scrollback_at(int logical_idx) const noexcept {
    // logical_idx 0 = oldest stored scrollback line
    const int oldest = (sb_head_ - sb_count_ + max_scrollback_) % max_scrollback_;
    const int phys = (oldest + logical_idx) % max_scrollback_;
    return sb_ring_[static_cast<size_t>(phys)];
}

std::span<const Cell> TerminalBuffer::line_by_abs_index(int abs_line, bool* wrapped_out) const noexcept {
    if (abs_line < sb_count_) {
        const auto& sb = scrollback_at(abs_line);
        if (wrapped_out) *wrapped_out = sb.wrapped;
        return std::span<const Cell>(sb.cells.data(), sb.cells.size());
    }
    const int scr_row = abs_line - sb_count_;
    if (scr_row >= 0 && scr_row < rows_) {
        if (wrapped_out) *wrapped_out = row_wrapped_[static_cast<size_t>(scr_row)];
        return screen_row(scr_row);
    }
    if (wrapped_out) *wrapped_out = false;
    return {};
}

std::span<const Cell> TerminalBuffer::visible_row(int view_row) const noexcept {
    if (view_row < 0 || view_row >= rows_) return {};
    if (viewport_offset_ == 0 || modes_.alt_screen) {
        return screen_row(view_row);
    }
    const int abs_line = sb_count_ - viewport_offset_ + view_row;
    return line_by_abs_index(abs_line);
}

std::span<const Cell> TerminalBuffer::screen_row(int row) const noexcept {
    if (row < 0 || row >= rows_) return {};
    return std::span<const Cell>(
        cells_.data() + static_cast<size_t>(row) * static_cast<size_t>(cols_),
        static_cast<size_t>(cols_));
}

const Cell& TerminalBuffer::cell_at(int row, int col) const noexcept {
    row = std::clamp(row, 0, rows_ - 1);
    col = std::clamp(col, 0, cols_ - 1);
    return cells_[static_cast<size_t>(row) * static_cast<size_t>(cols_) + static_cast<size_t>(col)];
}

int TerminalBuffer::view_row_to_abs_line(int view_row) const noexcept {
    return (modes_.alt_screen ? 0 : (sb_count_ - viewport_offset_)) + std::clamp(view_row, 0, rows_ - 1);
}

void TerminalBuffer::clear_inverse_in_abs_range(int abs_start, int abs_end) noexcept {
    if (modes_.alt_screen) return;
    const int max_abs = sb_count_ + rows_ - 1;
    if (max_abs < 0) return;
    if (abs_start > abs_end) std::swap(abs_start, abs_end);
    abs_start = std::clamp(abs_start, 0, max_abs);
    abs_end = std::clamp(abs_end, 0, max_abs);

    // Include any wrapped continuation lines immediately before abs_start or after abs_end
    while (abs_start > 0) {
        const int prev = abs_start - 1;
        bool prev_wrapped = false;
        if (prev < sb_count_) {
            prev_wrapped = scrollback_at(prev).wrapped;
        } else {
            const int sr = prev - sb_count_;
            if (sr >= 0 && sr < rows_) prev_wrapped = row_wrapped_[static_cast<size_t>(sr)];
        }
        if (!prev_wrapped) break;
        --abs_start;
    }
    while (abs_end < max_abs) {
        bool cur_wrapped = false;
        if (abs_end < sb_count_) {
            cur_wrapped = scrollback_at(abs_end).wrapped;
        } else {
            const int sr = abs_end - sb_count_;
            if (sr >= 0 && sr < rows_) cur_wrapped = row_wrapped_[static_cast<size_t>(sr)];
        }
        if (!cur_wrapped) break;
        ++abs_end;
    }

    bool changed = false;
    if ((pen_attrs_ & CellAttr::Inverse) != 0) {
        pen_attrs_ &= static_cast<uint16_t>(~CellAttr::Inverse);
        changed = true;
    }

    for (int line = abs_start; line <= abs_end; ++line) {
        if (line < sb_count_) {
            const int oldest = (sb_head_ - sb_count_ + max_scrollback_) % max_scrollback_;
            const int idx = (oldest + line) % max_scrollback_;
            for (Cell& c : sb_ring_[static_cast<size_t>(idx)].cells) {
                if ((c.attrs & CellAttr::Inverse) != 0) {
                    c.attrs &= static_cast<uint16_t>(~CellAttr::Inverse);
                    changed = true;
                }
            }
        } else {
            const int sr = line - sb_count_;
            if (sr >= 0 && sr < rows_) {
                Cell* row = mutable_row(sr);
                for (int col = 0; col < cols_; ++col) {
                    if ((row[col].attrs & CellAttr::Inverse) != 0) {
                        row[col].attrs &= static_cast<uint16_t>(~CellAttr::Inverse);
                        changed = true;
                    }
                }
                mark_row_dirty(sr);
            }
        }
    }
    if (changed) mark_all_dirty();
}

void TerminalBuffer::clear_selection() {
    if (selection_.active) {
        selection_.active = false;
        mark_all_dirty();
    }
}

void TerminalBuffer::start_selection(int view_row, int col) {
    start_selection_abs(view_row_to_abs_line(view_row), col);
}

void TerminalBuffer::start_selection_abs(int abs_line, int col) {
    const int max_line = (modes_.alt_screen ? 0 : sb_count_) + rows_ - 1;
    abs_line = std::clamp(abs_line, 0, std::max(0, max_line));
    col = std::clamp(col, 0, cols_ - 1);
    selection_.active = true;
    selection_.anchor = SelectionPoint{abs_line, col};
    selection_.end = selection_.anchor;
    mark_all_dirty();
}

void TerminalBuffer::update_selection(int view_row, int col) {
    if (!selection_.active) return;
    const int abs_line = view_row_to_abs_line(view_row);
    col = std::clamp(col, 0, cols_ - 1);
    SelectionPoint next{abs_line, col};
    if (next != selection_.end) {
        selection_.end = next;
        mark_all_dirty();
    }
}

void TerminalBuffer::extend_selection(int view_row, int col) {
    if (!selection_.active) return;
    const SelectionPoint target{view_row_to_abs_line(view_row), std::clamp(col, 0, cols_ - 1)};
    const auto [lo, hi] = selection_.ordered();
    if (target < lo) {
        // Shift+Click above existing selection: keep original end `hi` anchored so all marked text stays included!
        selection_.anchor = hi;
        selection_.end = target;
    } else if (target > hi) {
        // Shift+Click below existing selection: keep original start `lo` anchored!
        selection_.anchor = lo;
        selection_.end = target;
    } else {
        selection_.end = target;
    }
    mark_all_dirty();
}

void TerminalBuffer::select_word_at(int view_row, int col) {
    const auto row_cells = visible_row(view_row);
    if (row_cells.empty()) return;
    col = std::clamp(col, 0, static_cast<int>(row_cells.size()) - 1);
    auto is_word = [](uint32_t cp) {
        return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z') ||
               (cp >= '0' && cp <= '9') || cp == '_' || cp == '-' ||
               cp == '.' || cp == '/' || cp == ':' || cp == '~';
    };
    if (!is_word(row_cells[static_cast<size_t>(col)].codepoint)) {
        start_selection(view_row, col);
        return;
    }
    int left = col;
    while (left > 0 && is_word(row_cells[static_cast<size_t>(left - 1)].codepoint)) --left;
    int right = col;
    while (right + 1 < static_cast<int>(row_cells.size()) &&
           is_word(row_cells[static_cast<size_t>(right + 1)].codepoint)) ++right;

    const int abs_line = (modes_.alt_screen ? 0 : (sb_count_ - viewport_offset_)) + std::clamp(view_row, 0, rows_ - 1);
    selection_.active = true;
    selection_.anchor = SelectionPoint{abs_line, left};
    selection_.end = SelectionPoint{abs_line, right};
    mark_all_dirty();
}

void TerminalBuffer::select_line_at(int view_row) {
    const int abs_line = (modes_.alt_screen ? 0 : (sb_count_ - viewport_offset_)) + std::clamp(view_row, 0, rows_ - 1);
    selection_.active = true;
    selection_.anchor = SelectionPoint{abs_line, 0};
    selection_.end = SelectionPoint{abs_line, cols_ - 1};
    mark_all_dirty();
}

bool TerminalBuffer::is_cell_selected(int view_row, int col) const noexcept {
    if (!selection_.active) return false;
    const int abs_line = (modes_.alt_screen ? 0 : (sb_count_ - viewport_offset_)) + view_row;
    const SelectionPoint p{abs_line, col};
    const auto [lo, hi] = selection_.ordered();
    return p >= lo && p <= hi;
}

std::string TerminalBuffer::selected_text() const {
    if (!selection_.active) return {};
    const auto [lo, hi] = selection_.ordered();
    std::string out;

    for (int line = lo.line; line <= hi.line; ++line) {
        bool wrapped = false;
        std::span<const Cell> cells = modes_.alt_screen
            ? screen_row(line)
            : line_by_abs_index(line, &wrapped);
        if (cells.empty()) continue;

        int c_start = (line == lo.line) ? lo.col : 0;
        int c_end = (line == hi.line) ? hi.col : (static_cast<int>(cells.size()) - 1);
        c_start = std::clamp(c_start, 0, static_cast<int>(cells.size()) - 1);
        c_end = std::clamp(c_end, c_start, static_cast<int>(cells.size()) - 1);

        // Trim trailing spaces unless the line wrapped and we selected to its end
        int trim_end = c_end;
        if (!(wrapped && c_end == static_cast<int>(cells.size()) - 1)) {
            while (trim_end >= c_start && cells[static_cast<size_t>(trim_end)].codepoint == ' ' &&
                   !(cells[static_cast<size_t>(trim_end)].attrs & CellAttr::WideTrail)) {
                --trim_end;
            }
        }

        for (int c = c_start; c <= trim_end; ++c) {
            if (cells[static_cast<size_t>(c)].attrs & CellAttr::WideTrail) continue;
            append_utf8(out, cells[static_cast<size_t>(c)].codepoint);
        }

        if (line < hi.line && !wrapped) {
            out.push_back('\r');
            out.push_back('\n');
        }
    }
    return out;
}

} // namespace zt
