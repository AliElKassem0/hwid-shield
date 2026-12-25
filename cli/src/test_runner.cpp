#include "test_runner.h"

#include "collector.h"
#include "hooking.h"
#include "spoof_profiles.h"

#include <Windows.h>
#include <cstdio>
#include <array>
#include <string>

namespace hwid::cli {

namespace {

[[nodiscard]] std::wstring get_exe_dir() {
    std::array<wchar_t, MAX_PATH> buf{};
    GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    std::wstring path(buf.data());
    auto pos = path.find_last_of(L"\\/");
    if (pos != std::wstring::npos) path.resize(pos + 1);
    return path;
}

[[nodiscard]] std::wstring to_wstring(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring ws(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), ws.data(), len);
    return ws;
}

} // anonymous namespace

TestResult run_test(const TestConfig& config) {
    TestResult result;
    result.spoof_succeeded = false;

    auto exe_dir = get_exe_dir();
    std::wstring collector_path = exe_dir + L"hwid-collector.exe";
    std::wstring dll_path = exe_dir + L"spoof-dll.dll";

    // --- Step 1: Collect clean baseline ---
    std::printf("  [1/4] Collecting clean baseline...\n");

    auto baseline = hwid::collect_all();
    auto baseline_hash = hwid::composite_hash(baseline);
    auto baseline_json = hwid::serialize_json(baseline, baseline_hash);

    result.baseline_json_path = "baseline.json";
    hwid::write_json_file(baseline_json, result.baseline_json_path);

    // --- Step 2: Write spoof config ---
    std::printf("  [2/4] Configuring spoof profile %u...\n", config.profile);

    spoof::SpoofConfig spoof_cfg{};
    spoof_cfg.magic = spoof::config_magic;
    spoof_cfg.spoof_disk = config.spoof_disk;
    spoof_cfg.spoof_bios = config.spoof_bios;
    spoof_cfg.spoof_mac = config.spoof_mac;
    spoof_cfg.spoof_gpu = config.spoof_gpu;
    spoof_cfg.spoof_monitor = config.spoof_monitor;
    spoof_cfg.spoof_ram = config.spoof_ram;
    spoof_cfg.spoof_ntfs = config.spoof_ntfs;
    spoof_cfg.spoof_install = config.spoof_install;
    spoof_cfg.spoof_registry = config.spoof_registry;
    spoof_cfg.profile_index = config.profile;

    if (!spoof::write_config(spoof_cfg)) {
        std::fprintf(stderr, "  Failed to write spoof config\n");
        return result;
    }

    // --- Step 3: Run collector with spoof DLL injected ---
    std::printf("  [3/4] Running spoofed collector...\n");

    result.spoofed_json_path = "spoofed.json";
    std::wstring args = L"--batch --output ";
    args += to_wstring(result.spoofed_json_path);

    auto proc = spoof::create_suspended(collector_path.c_str(), args.c_str());
    if (!proc) {
        std::fprintf(stderr, "  Failed to create collector process\n");
        std::fprintf(stderr, "  Looked for: hwid-collector.exe in same directory\n");
        return result;
    }

    if (!spoof::inject_dll(proc->pid, dll_path.c_str())) {
        std::fprintf(stderr, "  DLL injection failed\n");
        TerminateProcess(proc->process, 1);
        CloseHandle(proc->thread);
        CloseHandle(proc->process);
        return result;
    }

    ResumeThread(proc->thread);
    spoof::wait_for_exit(*proc, 30000);
    CloseHandle(proc->thread);
    CloseHandle(proc->process);

    result.spoof_succeeded = true;

    std::printf("  [4/4] Collection complete.\n\n");
    return result;
}

} // namespace hwid::cli
