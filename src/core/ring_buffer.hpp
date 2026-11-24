#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace zt {

// Lock-free single-producer single-consumer byte ring buffer.
// Capacity must be a power of two. Zero allocations after construction.
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // intentional cache-line alignment padding
#endif
template <size_t Capacity = 262144>
class SpscByteRing {
    static_assert((Capacity & (Capacity - 1)) == 0 && Capacity >= 1024,
                  "Capacity must be a power of two >= 1024");
    static constexpr size_t kMask = Capacity - 1;

public:
    SpscByteRing() = default;
    SpscByteRing(const SpscByteRing&) = delete;
    SpscByteRing& operator=(const SpscByteRing&) = delete;

    // Producer: write up to data.size() bytes; returns bytes actually written.
    [[nodiscard]] size_t write(std::span<const uint8_t> data) noexcept {
        const size_t head = head_.load(std::memory_order_relaxed);
        const size_t tail = tail_.load(std::memory_order_acquire);
        const size_t free_space = Capacity - (head - tail);
        const size_t to_write = std::min(data.size(), free_space);
        if (to_write == 0) {
            return 0;
        }

        const size_t idx = head & kMask;
        const size_t first = std::min(to_write, Capacity - idx);
        std::memcpy(buf_.data() + idx, data.data(), first);
        if (to_write > first) {
            std::memcpy(buf_.data(), data.data() + first, to_write - first);
        }

        head_.store(head + to_write, std::memory_order_release);
        return to_write;
    }

    // Consumer: read up to out.size() bytes; returns bytes actually read.
    [[nodiscard]] size_t read(std::span<uint8_t> out) noexcept {
        const size_t tail = tail_.load(std::memory_order_relaxed);
        const size_t head = head_.load(std::memory_order_acquire);
        const size_t avail = head - tail;
        const size_t to_read = std::min(out.size(), avail);
        if (to_read == 0) {
            return 0;
        }

        const size_t idx = tail & kMask;
        const size_t first = std::min(to_read, Capacity - idx);
        std::memcpy(out.data(), buf_.data() + idx, first);
        if (to_read > first) {
            std::memcpy(out.data() + first, buf_.data(), to_read - first);
        }

        tail_.store(tail + to_read, std::memory_order_release);
        return to_read;
    }

    [[nodiscard]] size_t readable_bytes() const noexcept {
        return head_.load(std::memory_order_acquire) - tail_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] bool empty() const noexcept {
        return readable_bytes() == 0;
    }

    void clear() noexcept {
        tail_.store(head_.load(std::memory_order_acquire), std::memory_order_release);
    }

private:
    alignas(64) std::atomic<size_t> head_{0};
    alignas(64) std::atomic<size_t> tail_{0};
    alignas(64) std::array<uint8_t, Capacity> buf_{};
};
#ifdef _MSC_VER
#pragma warning(pop)
#endif

} // namespace zt
