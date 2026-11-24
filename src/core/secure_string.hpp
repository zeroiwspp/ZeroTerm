#pragma once

#include <windows.h>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace zt {

// RAII secret buffer that always wipes memory via SecureZeroMemory on destruction or clear.
// Non-copyable to avoid accidental secret duplication on the heap.
class SecureString {
public:
    SecureString() = default;

    explicit SecureString(std::string_view sv) {
        assign(sv);
    }

    SecureString(const SecureString&) = delete;
    SecureString& operator=(const SecureString&) = delete;

    SecureString(SecureString&& other) noexcept : data_(std::move(other.data_)) {
        other.data_.clear();
    }

    SecureString& operator=(SecureString&& other) noexcept {
        if (this != &other) {
            wipe();
            data_ = std::move(other.data_);
            other.data_.clear();
        }
        return *this;
    }

    ~SecureString() {
        wipe();
    }

    void assign(std::string_view sv) {
        wipe();
        data_.assign(sv.begin(), sv.end());
        data_.push_back('\0');
    }

    // Append bytes without leaving unwiped copies behind on heap reallocation.
    void append(std::string_view sv) {
        if (sv.empty()) return;
        const size_t cur_len = size();
        const size_t new_len = cur_len + sv.size();
        std::vector<char> next;
        next.reserve(new_len + 1);
        if (cur_len > 0) {
            next.insert(next.end(), data_.data(), data_.data() + cur_len);
        }
        next.insert(next.end(), sv.begin(), sv.end());
        next.push_back('\0');
        wipe();
        data_.swap(next);
        if (!next.empty()) {
            SecureZeroMemory(next.data(), next.capacity());
        }
    }

    // Pop the last UTF-8 codepoint in-place and zero the removed bytes immediately.
    void pop_back_utf8() noexcept {
        size_t len = size();
        if (len == 0) return;
        size_t new_len = len - 1;
        while (new_len > 0 && (static_cast<unsigned char>(data_[new_len]) & 0xC0u) == 0x80u) {
            --new_len;
        }
        SecureZeroMemory(data_.data() + new_len, len - new_len + 1);
        if (new_len == 0) {
            data_.clear();
        } else {
            data_.resize(new_len + 1);
            data_[new_len] = '\0';
        }
    }

    void wipe() noexcept {
        if (!data_.empty()) {
            SecureZeroMemory(data_.data(), data_.capacity());
            data_.clear();
        }
    }

    [[nodiscard]] bool empty() const noexcept {
        return size() == 0;
    }

    [[nodiscard]] size_t size() const noexcept {
        return data_.size() > 1 ? data_.size() - 1 : 0;
    }

    [[nodiscard]] const char* c_str() const noexcept {
        return data_.empty() ? "" : data_.data();
    }

    [[nodiscard]] std::string_view view() const noexcept {
        return std::string_view(c_str(), size());
    }

    [[nodiscard]] SecureString clone() const {
        return SecureString(view());
    }

private:
    std::vector<char> data_;
};

// UTF-8 <-> UTF-16 Win32 conversion helpers
[[nodiscard]] inline std::wstring utf8_to_wide(std::string_view utf8) {
    if (utf8.empty()) return {};
    const int needed = MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

[[nodiscard]] inline std::string wide_to_utf8(std::wstring_view wide) {
    if (wide.empty()) return {};
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

[[nodiscard]] inline SecureString wide_to_secure_utf8(std::wstring_view wide) {
    SecureString out;
    if (wide.empty()) return out;
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return out;
    std::vector<char> tmp(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), tmp.data(), needed, nullptr, nullptr);
    out.assign(std::string_view(tmp.data(), tmp.size()));
    SecureZeroMemory(tmp.data(), tmp.capacity());
    return out;
}

} // namespace zt
