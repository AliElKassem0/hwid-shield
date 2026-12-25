#include "spoof_profiles.h"

#include <optional>
#include <algorithm>

namespace hwid::spoof {

const SpoofProfile& get_profile(uint32_t index) {
    return profiles[std::min(index, static_cast<uint32_t>(profiles.size() - 1))];
}

bool write_config(const SpoofConfig& config) {
    HANDLE mapping = CreateFileMappingW(
        INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
        0, sizeof(SpoofConfig), shared_mem_name);
    if (!mapping) return false;

    auto* mem = static_cast<SpoofConfig*>(
        MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(SpoofConfig)));
    if (!mem) {
        CloseHandle(mapping);
        return false;
    }

    *mem = config;
    UnmapViewOfFile(mem);
    // Keep mapping open so the DLL can read it
    return true;
}

std::optional<SpoofConfig> read_config() {
    HANDLE mapping = OpenFileMappingW(FILE_MAP_READ, FALSE, shared_mem_name);
    if (!mapping) return std::nullopt;

    auto* mem = static_cast<const SpoofConfig*>(
        MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, sizeof(SpoofConfig)));
    if (!mem) {
        CloseHandle(mapping);
        return std::nullopt;
    }

    SpoofConfig config = *mem;
    UnmapViewOfFile(mem);
    CloseHandle(mapping);

    if (config.magic != config_magic) return std::nullopt;
    return config;
}

} // namespace hwid::spoof
