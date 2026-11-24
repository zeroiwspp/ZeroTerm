#pragma once

#include <algorithm>
#include <cstdint>
#include <functional>
#include <memory>
#include <utility>
#include <vector>

namespace zt::ui {

struct RectF {
    float left = 0.0f;
    float top = 0.0f;
    float right = 0.0f;
    float bottom = 0.0f;

    [[nodiscard]] float width() const noexcept { return std::max(0.0f, right - left); }
    [[nodiscard]] float height() const noexcept { return std::max(0.0f, bottom - top); }
    [[nodiscard]] bool contains(float x, float y) const noexcept {
        return x >= left && x <= right && y >= top && y <= bottom;
    }
};

enum class SplitAxis : uint8_t {
    Horizontal = 0, // Left | Right
    Vertical = 1,   // Top / Bottom
};

enum class DropZone : uint8_t {
    None = 0,
    Left,
    Right,
    Top,
    Bottom,
    Center,
};

// Generic binary split-pane layout tree (pure geometry + ownership, zero Win32 deps).
template <typename PaneT>
struct SplitNode {
    std::unique_ptr<PaneT> pane; // non-null for leaf nodes

    SplitAxis axis = SplitAxis::Horizontal;
    float ratio = 0.5f; // [0.15, 0.85]
    std::unique_ptr<SplitNode> first;
    std::unique_ptr<SplitNode> second;

    [[nodiscard]] bool is_leaf() const noexcept { return pane != nullptr; }

    static std::unique_ptr<SplitNode> make_leaf(std::unique_ptr<PaneT> p) {
        auto n = std::make_unique<SplitNode>();
        n->pane = std::move(p);
        return n;
    }

    static std::unique_ptr<SplitNode> make_split(
        SplitAxis ax,
        std::unique_ptr<SplitNode> a,
        std::unique_ptr<SplitNode> b,
        float r = 0.5f) {
        auto n = std::make_unique<SplitNode>();
        n->axis = ax;
        n->ratio = std::clamp(r, 0.15f, 0.85f);
        n->first = std::move(a);
        n->second = std::move(b);
        return n;
    }

    struct LeafLayout {
        PaneT* pane = nullptr;
        RectF rect{};
    };

    struct SplitterLayout {
        SplitNode* node = nullptr;
        SplitAxis axis = SplitAxis::Horizontal;
        RectF rect{};
        RectF parent_rect{};
    };

    void collect_layout(
        RectF bounds,
        float splitter_thickness,
        std::vector<LeafLayout>& leaves_out,
        std::vector<SplitterLayout>& splitters_out) {
        if (is_leaf()) {
            leaves_out.push_back({pane.get(), bounds});
            return;
        }
        if (!first || !second) return;

        const float r = std::clamp(ratio, 0.15f, 0.85f);
        if (axis == SplitAxis::Horizontal) {
            const float avail = std::max(0.0f, bounds.width() - splitter_thickness);
            const float w1 = avail * r;
            const RectF r1{bounds.left, bounds.top, bounds.left + w1, bounds.bottom};
            const RectF bar{r1.right, bounds.top, r1.right + splitter_thickness, bounds.bottom};
            const RectF r2{bar.right, bounds.top, bounds.right, bounds.bottom};
            splitters_out.push_back({this, axis, bar, bounds});
            first->collect_layout(r1, splitter_thickness, leaves_out, splitters_out);
            second->collect_layout(r2, splitter_thickness, leaves_out, splitters_out);
        } else {
            const float avail = std::max(0.0f, bounds.height() - splitter_thickness);
            const float h1 = avail * r;
            const RectF r1{bounds.left, bounds.top, bounds.right, bounds.top + h1};
            const RectF bar{bounds.left, r1.bottom, bounds.right, r1.bottom + splitter_thickness};
            const RectF r2{bounds.left, bar.bottom, bounds.right, bounds.bottom};
            splitters_out.push_back({this, axis, bar, bounds});
            first->collect_layout(r1, splitter_thickness, leaves_out, splitters_out);
            second->collect_layout(r2, splitter_thickness, leaves_out, splitters_out);
        }
    }

    [[nodiscard]] size_t leaf_count() const noexcept {
        if (is_leaf()) return 1;
        return (first ? first->leaf_count() : 0) + (second ? second->leaf_count() : 0);
    }

    void for_each_pane(const std::function<void(PaneT&)>& fn) {
        if (is_leaf()) {
            fn(*pane);
            return;
        }
        if (first) first->for_each_pane(fn);
        if (second) second->for_each_pane(fn);
    }

    PaneT* first_pane() noexcept {
        if (is_leaf()) return pane.get();
        return first ? first->first_pane() : (second ? second->first_pane() : nullptr);
    }

    // Split the leaf matching `target_id` by attaching `new_subtree` on the requested DropZone side.
    static bool split_at(
        std::unique_ptr<SplitNode>& slot,
        uint64_t target_id,
        DropZone zone,
        std::unique_ptr<SplitNode> new_subtree) {
        return split_at_ref(slot, target_id, zone, new_subtree);
    }

    static bool split_at_ref(
        std::unique_ptr<SplitNode>& slot,
        uint64_t target_id,
        DropZone zone,
        std::unique_ptr<SplitNode>& new_subtree) {
        if (!slot || !new_subtree) return false;
        if (slot->is_leaf()) {
            if (slot->pane->id != target_id) return false;
            const SplitAxis ax = (zone == DropZone::Left || zone == DropZone::Right)
                ? SplitAxis::Horizontal
                : SplitAxis::Vertical;
            const bool new_first = (zone == DropZone::Left || zone == DropZone::Top);
            auto existing = std::move(slot);
            if (new_first) {
                slot = make_split(ax, std::move(new_subtree), std::move(existing), 0.5f);
            } else {
                slot = make_split(ax, std::move(existing), std::move(new_subtree), 0.5f);
            }
            return true;
        }
        return split_at_ref(slot->first, target_id, zone, new_subtree) ||
               split_at_ref(slot->second, target_id, zone, new_subtree);
    }

    // Extract and detach a leaf pane by id, collapsing its parent split node cleanly.
    // Returns the extracted PaneT (or nullptr if not found).
    static std::unique_ptr<PaneT> extract_pane(std::unique_ptr<SplitNode>& slot, uint64_t pane_id) {
        if (!slot) return nullptr;
        if (slot->is_leaf()) {
            if (slot->pane->id == pane_id) {
                auto p = std::move(slot->pane);
                slot.reset();
                return p;
            }
            return nullptr;
        }
        if (auto p = extract_pane(slot->first, pane_id)) {
            if (!slot->first) {
                slot = std::move(slot->second);
            }
            return p;
        }
        if (auto p = extract_pane(slot->second, pane_id)) {
            if (!slot->second) {
                slot = std::move(slot->first);
            }
            return p;
        }
        return nullptr;
    }

    // Swap two leaf panes in place by id (used for Center drop zone).
    static bool swap_panes(SplitNode* root, uint64_t id_a, uint64_t id_b) noexcept {
        if (!root || id_a == id_b) return false;
        SplitNode* na = find_leaf_node(root, id_a);
        SplitNode* nb = find_leaf_node(root, id_b);
        if (!na || !nb) return false;
        std::swap(na->pane, nb->pane);
        return true;
    }

    static SplitNode* find_leaf_node(SplitNode* node, uint64_t pane_id) noexcept {
        if (!node) return nullptr;
        if (node->is_leaf()) return (node->pane->id == pane_id) ? node : nullptr;
        if (auto* f = find_leaf_node(node->first.get(), pane_id)) return f;
        return find_leaf_node(node->second.get(), pane_id);
    }
};

// Classify a cursor point inside a pane rect into a docking DropZone.
[[nodiscard]] inline DropZone compute_drop_zone(RectF pane_rc, float x, float y) noexcept {
    if (!pane_rc.contains(x, y) || pane_rc.width() <= 1.0f || pane_rc.height() <= 1.0f) {
        return DropZone::None;
    }
    const float nx = (x - pane_rc.left) / pane_rc.width();
    const float ny = (y - pane_rc.top) / pane_rc.height();
    constexpr float kEdge = 0.28f;

    const float dl = nx;
    const float dr = 1.0f - nx;
    const float dt = ny;
    const float db = 1.0f - ny;
    const float best = std::min({dl, dr, dt, db});
    if (best > kEdge) return DropZone::Center;
    if (best == dl) return DropZone::Left;
    if (best == dr) return DropZone::Right;
    if (best == dt) return DropZone::Top;
    return DropZone::Bottom;
}

// Compute the highlighted preview rect for a DropZone inside a pane rect.
[[nodiscard]] inline RectF drop_zone_preview_rect(RectF pane_rc, DropZone zone) noexcept {
    const float mx = (pane_rc.left + pane_rc.right) * 0.5f;
    const float my = (pane_rc.top + pane_rc.bottom) * 0.5f;
    switch (zone) {
    case DropZone::Left:   return {pane_rc.left, pane_rc.top, mx, pane_rc.bottom};
    case DropZone::Right:  return {mx, pane_rc.top, pane_rc.right, pane_rc.bottom};
    case DropZone::Top:    return {pane_rc.left, pane_rc.top, pane_rc.right, my};
    case DropZone::Bottom: return {pane_rc.left, my, pane_rc.right, pane_rc.bottom};
    case DropZone::Center: return pane_rc;
    default:               return {};
    }
}

} // namespace zt::ui
