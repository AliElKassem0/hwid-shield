#pragma once

#include <Windows.h>
#include <string>
#include <cstdint>
#include <chrono>
#include <functional>

namespace hwid {

class ScopedHandle {
public:
    ScopedHandle() noexcept = default;
    explicit ScopedHandle(HANDLE h) noexcept;
    ~ScopedHandle();

    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    ScopedHandle(ScopedHandle&& other) noexcept;
    ScopedHandle& operator=(ScopedHandle&& other) noexcept;

    [[nodiscard]] HANDLE get() const noexcept;
    [[nodiscard]] bool valid() const noexcept;
    explicit operator bool() const noexcept;

    HANDLE release() noexcept;
    void reset(HANDLE h = INVALID_HANDLE_VALUE) noexcept;

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

class ScopedRegKey {
public:
    ScopedRegKey() noexcept = default;
    explicit ScopedRegKey(HKEY k) noexcept;
    ~ScopedRegKey();

    ScopedRegKey(const ScopedRegKey&) = delete;
    ScopedRegKey& operator=(const ScopedRegKey&) = delete;
    ScopedRegKey(ScopedRegKey&& other) noexcept;
    ScopedRegKey& operator=(ScopedRegKey&& other) noexcept;

    [[nodiscard]] HKEY get() const noexcept;
    [[nodiscard]] bool valid() const noexcept;
    explicit operator bool() const noexcept;

private:
    HKEY key_ = nullptr;
};

struct TimedValue {
    std::string value;
    double microseconds = 0.0;
};

struct HwidData {
    TimedValue disk_serial;
    TimedValue bios_uuid;
    TimedValue cpu_id;
    TimedValue mac_addresses;
    TimedValue gpu_info;
    TimedValue monitor_edid;
    TimedValue ram_serials;
    TimedValue ntfs_timestamp;
    TimedValue install_date;
    TimedValue registry_history;
};

[[nodiscard]] std::string bytes_to_hex(const uint8_t* data, size_t len);

template<typename F>
[[nodiscard]] TimedValue timed(F&& fn) {
    auto start = std::chrono::high_resolution_clock::now();
    auto value = fn();
    auto end = std::chrono::high_resolution_clock::now();
    double us = std::chrono::duration<double, std::micro>(end - start).count();
    return {std::move(value), us};
}

} // namespace hwid
