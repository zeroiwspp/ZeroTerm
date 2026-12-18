#include "test_harness.hpp"

#include "core/ring_buffer.hpp"
#include "pty/conpty_session.hpp"
#include "ui/pane_layout.hpp"
#include "vt/buffer.hpp"
#include "vt/parser.hpp"

#include <array>
#include <cstring>

ZT_TEST(vt_basic_text_and_sgr_truecolor) {
    zt::TerminalBuffer buf(40, 10, 100);
    zt::VtParser parser(buf);

    parser.feed("Hello \x1b[1;38;2;255;128;64mZeroTerm\x1b[0m!");
    ZT_ASSERT_EQ(buf.cell_at(0, 0).codepoint, 'H');
    ZT_ASSERT_EQ(buf.cell_at(0, 6).codepoint, 'Z');
    ZT_ASSERT((buf.cell_at(0, 6).attrs & zt::CellAttr::Bold) != 0);
    ZT_ASSERT_EQ(buf.cell_at(0, 6).fg, zt::PackedColor::rgb(255, 128, 64));
    ZT_ASSERT_EQ(buf.cell_at(0, 14).codepoint, '!');
    ZT_ASSERT_EQ(buf.cell_at(0, 14).fg, zt::PackedColor::kDefault);
}

ZT_TEST(vt_cursor_scroll_and_alt_screen) {
    zt::TerminalBuffer buf(20, 5, 50);
    zt::VtParser parser(buf);

    parser.feed("Line1\r\nLine2\r\nLine3\r\nLine4\r\nLine5\r\nLine6");
    ZT_ASSERT(buf.scrollback_count() >= 1);
    ZT_ASSERT_EQ(buf.cell_at(4, 0).codepoint, 'L');
    ZT_ASSERT_EQ(buf.cell_at(4, 4).codepoint, '6');

    // Enter alt screen, write, leave alt screen -> main screen restored
    parser.feed("\x1b[?1049hALT");
    ZT_ASSERT(buf.modes().alt_screen);
    ZT_ASSERT_EQ(buf.cell_at(0, 0).codepoint, 'A');
    parser.feed("\x1b[?1049l");
    ZT_ASSERT(!buf.modes().alt_screen);
    ZT_ASSERT_EQ(buf.cell_at(4, 4).codepoint, '6');
}

ZT_TEST(vt_utf8_wide_and_selection) {
    zt::TerminalBuffer buf(20, 4, 20);
    zt::VtParser parser(buf);

    // Split a 3-byte UTF-8 CJK character U+4E2D (中: E4 B8 AD) across two feed() calls
    parser.feed("A\xE4\xB8");
    parser.feed("\xAD" "B");
    ZT_ASSERT_EQ(buf.cell_at(0, 0).codepoint, 'A');
    ZT_ASSERT_EQ(buf.cell_at(0, 1).codepoint, 0x4E2Du);
    ZT_ASSERT((buf.cell_at(0, 1).attrs & zt::CellAttr::WideLead) != 0);
    ZT_ASSERT((buf.cell_at(0, 2).attrs & zt::CellAttr::WideTrail) != 0);
    ZT_ASSERT_EQ(buf.cell_at(0, 3).codepoint, 'B');

    buf.start_selection(0, 0);
    buf.update_selection(0, 3);
    ZT_ASSERT_EQ(buf.selected_text(), std::string("A\xE4\xB8\xAD" "B"));

    // Verify OSC 52 decodes valid base64 writes and strictly blocks "?" clipboard reads
    std::string clip_out;
    buf.on_clipboard_write = [&](std::string_view s) { clip_out.assign(s); };
    parser.feed("\x1b]52;c;?\x07");
    ZT_ASSERT(clip_out.empty());
    parser.feed("\x1b]52;c;SGVsbG8=\x07"); // "Hello"
    ZT_ASSERT_EQ(clip_out, "Hello");
}

ZT_TEST(core_spsc_ring_buffer) {
    zt::SpscByteRing<1024> ring;
    const std::string_view msg = "ZeroTerm lock-free SPSC ring test!";
    const size_t w = ring.write(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()));
    ZT_ASSERT_EQ(w, msg.size());

    std::array<uint8_t, 64> out{};
    const size_t r = ring.read(out);
    ZT_ASSERT_EQ(r, msg.size());
    ZT_ASSERT(std::memcmp(out.data(), msg.data(), msg.size()) == 0);
    ZT_ASSERT(ring.empty());
}

ZT_TEST(ui_split_pane_tree_layout_and_rearrange) {
    struct MockPane { uint64_t id; };
    using Node = zt::ui::SplitNode<MockPane>;

    auto root = Node::make_leaf(std::make_unique<MockPane>(MockPane{1}));
    ZT_ASSERT_EQ(root->leaf_count(), 1u);

    // Split Right (1 | 2)
    ZT_ASSERT(Node::split_at(root, 1, zt::ui::DropZone::Right, Node::make_leaf(std::make_unique<MockPane>(MockPane{2}))));
    ZT_ASSERT_EQ(root->leaf_count(), 2u);

    // Split Bottom on pane 2 -> (1 | (2 / 3))
    ZT_ASSERT(Node::split_at(root, 2, zt::ui::DropZone::Bottom, Node::make_leaf(std::make_unique<MockPane>(MockPane{3}))));
    ZT_ASSERT_EQ(root->leaf_count(), 3u);

    std::vector<Node::LeafLayout> leaves;
    std::vector<Node::SplitterLayout> splitters;
    root->collect_layout({0, 0, 1004, 604}, 4.0f, leaves, splitters);
    ZT_ASSERT_EQ(leaves.size(), 3u);
    ZT_ASSERT_EQ(splitters.size(), 2u);
    ZT_ASSERT_EQ(leaves[0].pane->id, 1u);
    ZT_ASSERT_EQ(leaves[1].pane->id, 2u);
    ZT_ASSERT_EQ(leaves[2].pane->id, 3u);
    ZT_ASSERT(leaves[0].rect.width() > 499.0f && leaves[0].rect.width() < 501.0f);
    ZT_ASSERT(leaves[1].rect.height() > 299.0f && leaves[1].rect.height() < 301.0f);

    // Swap pane 1 and pane 3
    ZT_ASSERT(Node::swap_panes(root.get(), 1, 3));
    leaves.clear();
    splitters.clear();
    root->collect_layout({0, 0, 1004, 604}, 4.0f, leaves, splitters);
    ZT_ASSERT_EQ(leaves[0].pane->id, 3u);
    ZT_ASSERT_EQ(leaves[2].pane->id, 1u);

    // Extract pane 2 -> tree collapses cleanly to 2 leaves (3 | 1)
    auto p2 = Node::extract_pane(root, 2);
    ZT_ASSERT(p2 != nullptr && p2->id == 2u);
    ZT_ASSERT_EQ(root->leaf_count(), 2u);

    // Drop zone classification
    const zt::ui::RectF box{0, 0, 200, 100};
    ZT_ASSERT_EQ(zt::ui::compute_drop_zone(box, 10, 50), zt::ui::DropZone::Left);
    ZT_ASSERT_EQ(zt::ui::compute_drop_zone(box, 190, 50), zt::ui::DropZone::Right);
    ZT_ASSERT_EQ(zt::ui::compute_drop_zone(box, 100, 10), zt::ui::DropZone::Top);
    ZT_ASSERT_EQ(zt::ui::compute_drop_zone(box, 100, 90), zt::ui::DropZone::Bottom);
    ZT_ASSERT_EQ(zt::ui::compute_drop_zone(box, 100, 50), zt::ui::DropZone::Center);
}

ZT_TEST(pty_detect_powershell_and_cmd) {
    const auto ps = zt::ConPtySession::detect_powershell();
    const auto cmd = zt::ConPtySession::detect_cmd();
    ZT_ASSERT(!ps.exe_path.empty());
    ZT_ASSERT(!ps.display_name.empty());
    ZT_ASSERT(!cmd.exe_path.empty());
    ZT_ASSERT_EQ(cmd.display_name, "Command Prompt");
}

ZT_TEST(vt_resize_reflow_preserves_text_on_shrink_and_grow) {
    zt::TerminalBuffer buf(80, 10, 200);
    zt::VtParser parser(buf);
    const std::string long_line = "Nov 23 17:13:52 VM1003324 tsserver[2547]: INFO |Accounting| tail_must_survive_resize";
    parser.feed(long_line + "\r\nsecond_line_prompt$ ");

    // Simulate dragging a split-pane divider far left (shrinking down to 24 cols)
    buf.resize(24, 10);
    // Then dragging it right back to 100 cols
    buf.resize(100, 10);

    // Reconstruct row 0 and verify not a single character was truncated/lost!
    std::string row0;
    for (const auto& c : buf.screen_row(0)) {
        row0.push_back(static_cast<char>(c.codepoint));
    }
    while (!row0.empty() && row0.back() == ' ') row0.pop_back();
    ZT_ASSERT_EQ(row0, long_line);

    std::string row1;
    for (const auto& c : buf.screen_row(1)) {
        row1.push_back(static_cast<char>(c.codepoint));
    }
    while (!row1.empty() && row1.back() == ' ') row1.pop_back();
    ZT_ASSERT_EQ(row1, std::string("second_line_prompt$"));
    ZT_ASSERT_EQ(buf.cursor_row(), 1);
    ZT_ASSERT_EQ(buf.cursor_col(), 20);
}

ZT_TEST(vt_alternate_scroll_mode_1007) {
    zt::TerminalBuffer buf(80, 24, 100);
    zt::VtParser parser(buf);
    ZT_ASSERT(buf.modes().alt_scroll_mode);
    parser.feed("\x1b[?1007l");
    ZT_ASSERT(!buf.modes().alt_scroll_mode);
    parser.feed("\x1b[?1007h");
    ZT_ASSERT(buf.modes().alt_scroll_mode);
}

ZT_TEST(vt_shift_click_extend_selection_up_and_down) {
    zt::TerminalBuffer buf(20, 4, 100);
    zt::VtParser parser(buf);
    parser.feed("line-0\r\nline-1\r\nline-2\r\nline-3\r\nline-4\r\nline-5");
    // Visible rows at viewport_offset=0 are line-2, line-3, line-4, line-5 (sb_count=2)
    ZT_ASSERT_EQ(buf.scrollback_count(), 2);

    // Mark "line-5" on the bottom visible row (view_row=3, cols 0..5)
    buf.start_selection(3, 0);
    buf.update_selection(3, 5);
    ZT_ASSERT_EQ(buf.selected_text(), std::string("line-5"));

    // Scroll up into scrollback so line-0 is at view_row=0, then Shift+Click at (0, 0)
    buf.scroll_viewport(2);
    buf.extend_selection(0, 0);
    // Entire range from line-0 through the full previously-marked "line-5" must stay selected!
    ZT_ASSERT_EQ(buf.selected_text(), std::string("line-0\r\nline-1\r\nline-2\r\nline-3\r\nline-4\r\nline-5"));

    // Now test extending downward from a mid-screen word selection
    buf.reset_viewport_scroll();
    buf.start_selection(0, 0); // "line-2"
    buf.update_selection(0, 5);
    buf.extend_selection(2, 5); // down to "line-4"
    ZT_ASSERT_EQ(buf.selected_text(), std::string("line-2\r\nline-3\r\nline-4"));
}

ZT_TEST(vt_clear_inverse_on_ctrl_c_after_bracketed_paste) {
    zt::TerminalBuffer buf(20, 4, 50);
    zt::VtParser parser(buf);
    // Simulate prompt + Bash 5.1 bracketed-paste reverse-video highlight (SGR 7)
    parser.feed("user$ \x1b[7mecho pasted-cmd");
    ZT_ASSERT((buf.cell_at(0, 6).attrs & zt::CellAttr::Inverse) != 0);
    ZT_ASSERT((buf.cell_at(0, 10).attrs & zt::CellAttr::Inverse) != 0);

    // Ctrl+C clears inverse highlight on the pasted line and pen
    buf.clear_inverse_in_abs_range(0, buf.cursor_abs_line());
    ZT_ASSERT((buf.cell_at(0, 6).attrs & zt::CellAttr::Inverse) == 0);
    ZT_ASSERT((buf.cell_at(0, 10).attrs & zt::CellAttr::Inverse) == 0);

    // Subsequent text printed after Ctrl+C must NOT inherit stuck Inverse
    parser.feed("^C\r\nuser$ ");
    ZT_ASSERT((buf.cell_at(1, 0).attrs & zt::CellAttr::Inverse) == 0);
}
