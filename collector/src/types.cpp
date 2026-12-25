#include "types.h"

#include <array>
#include <utility>

namespace hwid {

// --- ScopedHandle ---

ScopedHandle::ScopedHandle(HANDLE h) noexcept : handle_(h) {}

ScopedHandle::~ScopedHandle() {
    if (handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr) {
        CloseHandle(handle_);
    }
}

ScopedHandle::ScopedHandle(ScopedHandle&& other) noexcept
    : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE)) {}

ScopedHandle& ScopedHandle::operator=(ScopedHandle&& other) noexcept {
    if (this != &other) {
        reset();
        handle_ = std::exchange(other.handle_, INVALID_HANDLE_VALUE);
    }
    return *this;
}

HANDLE ScopedHandle::get() const noexcept { return handle_; }

bool ScopedHandle::valid() const noexcept {
    return handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr;
}

ScopedHandle::operator bool() const noexcept { return valid(); }

HANDLE ScopedHandle::release() noexcept {
    return std::exchange(handle_, INVALID_HANDLE_VALUE);
}

void ScopedHandle::reset(HANDLE h) noexcept {
    if (handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr) {
        CloseHandle(handle_);
    }
    handle_ = h;
}

// --- ScopedRegKey ---

ScopedRegKey::ScopedRegKey(HKEY k) noexcept : key_(k) {}

ScopedRegKey::~ScopedRegKey() {
    if (key_ != nullptr) {
        RegCloseKey(key_);
    }
}

ScopedRegKey::ScopedRegKey(ScopedRegKey&& other) noexcept
    : key_(std::exchange(other.key_, nullptr)) {}

ScopedRegKey& ScopedRegKey::operator=(ScopedRegKey&& other) noexcept {
    if (this != &other) {
        if (key_ != nullptr) RegCloseKey(key_);
        key_ = std::exchange(other.key_, nullptr);
    }
    return *this;
}

HKEY ScopedRegKey::get() const noexcept { return key_; }
bool ScopedRegKey::valid() const noexcept { return key_ != nullptr; }
ScopedRegKey::operator bool() const noexcept { return valid(); }

// --- Utilities ---

std::string bytes_to_hex(const uint8_t* data, size_t len) {
    constexpr std::array<char, 16> hex_chars = {
        '0','1','2','3','4','5','6','7','8','9','A','B','C','D','E','F'
    };

    std::string result;
    result.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        result.push_back(hex_chars[data[i] >> 4]);
        result.push_back(hex_chars[data[i] & 0x0F]);
    }
    return result;
}

} // namespace hwid
