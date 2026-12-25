#include "module_scanner.h"

#include <TlHelp32.h>
#include <Psapi.h>
#include <set>
#include <algorithm>

namespace hwid::detect {

namespace {

constexpr int score_per_hidden_module = 25;
constexpr int score_per_injected_region = 15;
constexpr int score_per_suspicious_alloc = 10;

struct MemoryRegionInfo {
    uintptr_t base;
    size_t size;
    DWORD protect;
    DWORD type;
};

// Collect all memory regions that have executable permissions
std::vector<MemoryRegionInfo> enumerate_executable_regions() {
    std::vector<MemoryRegionInfo> regions;
    MEMORY_BASIC_INFORMATION mbi{};
    auto* addr = static_cast<uint8_t*>(nullptr);

    while (VirtualQuery(addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        bool executable = (mbi.Protect & PAGE_EXECUTE) ||
                          (mbi.Protect & PAGE_EXECUTE_READ) ||
                          (mbi.Protect & PAGE_EXECUTE_READWRITE) ||
                          (mbi.Protect & PAGE_EXECUTE_WRITECOPY);

        if (mbi.State == MEM_COMMIT && executable) {
            regions.push_back({
                reinterpret_cast<uintptr_t>(mbi.BaseAddress),
                mbi.RegionSize,
                mbi.Protect,
                mbi.Type
            });
        }

        addr = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        if (reinterpret_cast<uintptr_t>(addr) < reinterpret_cast<uintptr_t>(mbi.BaseAddress)) {
            break;
        }
    }
    return regions;
}

// Collect base addresses of all modules visible through the PEB (Module32First/Next)
std::set<uintptr_t> enumerate_peb_modules() {
    std::set<uintptr_t> bases;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                           GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return bases;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);

    if (Module32FirstW(snap, &me)) {
        do {
            bases.insert(reinterpret_cast<uintptr_t>(me.modBaseAddr));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return bases;
}

// Collect base addresses from VirtualQuery (finds memory-mapped images regardless of PEB)
std::set<uintptr_t> enumerate_vq_images() {
    std::set<uintptr_t> bases;
    MEMORY_BASIC_INFORMATION mbi{};
    auto* addr = static_cast<uint8_t*>(nullptr);

    while (VirtualQuery(addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE &&
            mbi.AllocationBase == mbi.BaseAddress) {
            // Check for PE header at base
            auto* dos = static_cast<IMAGE_DOS_HEADER*>(mbi.BaseAddress);
            if (mbi.RegionSize >= sizeof(IMAGE_DOS_HEADER) &&
                dos->e_magic == IMAGE_DOS_SIGNATURE) {
                bases.insert(reinterpret_cast<uintptr_t>(mbi.BaseAddress));
            }
        }

        addr = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        if (reinterpret_cast<uintptr_t>(addr) < reinterpret_cast<uintptr_t>(mbi.BaseAddress)) {
            break;
        }
    }
    return bases;
}

} // anonymous namespace

ModuleScanReport scan_modules_and_memory() {
    ModuleScanReport report{};
    report.hidden_modules = 0;
    report.injected_regions = 0;
    report.suspicious_allocations = 0;

    // Phase 1: Detect hidden modules (in VirtualQuery but not in PEB module list)
    auto peb_modules = enumerate_peb_modules();
    auto vq_images = enumerate_vq_images();

    for (auto base : vq_images) {
        if (peb_modules.find(base) == peb_modules.end()) {
            ModuleAnomaly anomaly;
            anomaly.description = "PE image in memory not listed in PEB module list (hidden DLL)";
            anomaly.address = base;
            anomaly.is_hidden_module = true;
            anomaly.is_injected_code = false;

            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<void*>(base), &mbi, sizeof(mbi))) {
                anomaly.size = mbi.RegionSize;
            }

            report.anomalies.push_back(std::move(anomaly));
            report.hidden_modules++;
        }
    }

    // Phase 2: Find executable private memory (not backed by any file — classic code injection)
    auto exec_regions = enumerate_executable_regions();
    for (const auto& region : exec_regions) {
        if (region.type == MEM_PRIVATE) {
            bool is_rwx = (region.protect & PAGE_EXECUTE_READWRITE) != 0;

            ModuleAnomaly anomaly;
            anomaly.address = region.base;
            anomaly.size = region.size;
            anomaly.is_hidden_module = false;

            if (is_rwx) {
                anomaly.description = "RWX private memory region (likely injected code or trampoline)";
                anomaly.is_injected_code = true;
                report.injected_regions++;
            } else {
                anomaly.description = "Executable private memory (suspicious allocation)";
                anomaly.is_injected_code = false;
                report.suspicious_allocations++;
            }

            report.anomalies.push_back(std::move(anomaly));
        }
    }

    report.total_score = report.hidden_modules * score_per_hidden_module +
                         report.injected_regions * score_per_injected_region +
                         report.suspicious_allocations * score_per_suspicious_alloc;

    return report;
}

} // namespace hwid::detect
