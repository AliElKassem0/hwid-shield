#include "hooking.h"
#include "spoof_profiles.h"

#include <Windows.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <optional>

namespace {

struct CliArgs {
    bool spoof_disk = false;
    bool spoof_bios = false;
    bool spoof_mac = false;
    bool spoof_gpu = false;
    uint32_t profile = 0;
    std::wstring target;
};

void print_usage() {
    std::printf("Usage: hwid-spoofer --spoof <targets> --target <collector.exe> [--profile <n>]\n\n");
    std::printf("  targets: disk, bios, mac, gpu, all (comma-separated)\n");
    std::printf("  profile: 0-%zu (default: 0)\n\n", hwid::spoof::profiles.size() - 1);
    std::printf("Available profiles:\n");
    for (size_t i = 0; i < hwid::spoof::profiles.size(); ++i) {
        std::printf("  %zu: %.*s\n", i,
            static_cast<int>(hwid::spoof::profiles[i].name.size()),
            hwid::spoof::profiles[i].name.data());
    }
}

[[nodiscard]] std::optional<CliArgs> parse_args(int argc, wchar_t* argv[]) {
    CliArgs args;

    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--spoof") == 0 && i + 1 < argc) {
            ++i;
            std::wstring targets = argv[i];
            if (targets.find(L"all") != std::wstring::npos) {
                args.spoof_disk = args.spoof_bios = args.spoof_mac = args.spoof_gpu = true;
            } else {
                if (targets.find(L"disk") != std::wstring::npos) args.spoof_disk = true;
                if (targets.find(L"bios") != std::wstring::npos) args.spoof_bios = true;
                if (targets.find(L"mac")  != std::wstring::npos) args.spoof_mac = true;
                if (targets.find(L"gpu")  != std::wstring::npos) args.spoof_gpu = true;
            }
        } else if (wcscmp(argv[i], L"--target") == 0 && i + 1 < argc) {
            args.target = argv[++i];
        } else if (wcscmp(argv[i], L"--profile") == 0 && i + 1 < argc) {
            args.profile = static_cast<uint32_t>(_wtoi(argv[++i]));
        }
    }

    if (args.target.empty()) return std::nullopt;
    if (!args.spoof_disk && !args.spoof_bios && !args.spoof_mac && !args.spoof_gpu) {
        return std::nullopt;
    }
    return args;
}

[[nodiscard]] std::wstring get_dll_path() {
    std::array<wchar_t, MAX_PATH> buf{};
    GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));

    std::wstring path(buf.data());
    auto pos = path.find_last_of(L"\\/");
    if (pos != std::wstring::npos) path.resize(pos + 1);
    path += L"spoof-dll.dll";
    return path;
}

} // anonymous namespace

int wmain(int argc, wchar_t* argv[]) {
    auto args = parse_args(argc, argv);
    if (!args) {
        print_usage();
        return 1;
    }

    const auto& profile = hwid::spoof::get_profile(args->profile);
    std::printf("=== HWID Shield - Spoofer ===\n\n");
    std::printf("Profile: %.*s\n",
        static_cast<int>(profile.name.size()), profile.name.data());
    std::printf("Spoofing:%s%s%s%s\n",
        args->spoof_disk ? " disk" : "",
        args->spoof_bios ? " bios" : "",
        args->spoof_mac  ? " mac"  : "",
        args->spoof_gpu  ? " gpu"  : "");

    hwid::spoof::SpoofConfig config{};
    config.magic = hwid::spoof::config_magic;
    config.spoof_disk = args->spoof_disk;
    config.spoof_bios = args->spoof_bios;
    config.spoof_mac = args->spoof_mac;
    config.spoof_gpu = args->spoof_gpu;
    config.profile_index = args->profile;

    if (!hwid::spoof::write_config(config)) {
        std::fprintf(stderr, "Failed to create shared config\n");
        return 1;
    }

    std::printf("Creating target process (suspended)...\n");
    auto proc = hwid::spoof::create_suspended(args->target.c_str());
    if (!proc) {
        std::fprintf(stderr, "Failed to create process: %s\n", "check path");
        return 1;
    }
    std::printf("Target PID: %lu\n", proc->pid);

    auto dll_path = get_dll_path();
    std::printf("Injecting DLL...\n");
    if (!hwid::spoof::inject_dll(proc->pid, dll_path.c_str())) {
        std::fprintf(stderr, "DLL injection failed\n");
        TerminateProcess(proc->process, 1);
        CloseHandle(proc->thread);
        CloseHandle(proc->process);
        return 1;
    }

    std::printf("Resuming target...\n\n");
    hwid::spoof::resume_and_close(*proc);

    std::printf("Spoofer active. The collector will see fake hardware IDs.\n");
    std::printf("Press Enter to exit (DLL will be unloaded)...\n");
    std::getchar();

    return 0;
}
