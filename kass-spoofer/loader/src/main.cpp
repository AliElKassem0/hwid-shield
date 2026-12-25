#include "service.h"
#include "comms.h"
#include "dse_bypass.h"

#include <cstdio>
#include <cstring>
#include <string>

static void PrintUsage()
{
    std::printf(
        "Kass Spoofer Loader v%d.%d\n\n"
        "Usage: kass-loader <command> [options]\n\n"
        "Commands:\n"
        "  install <path>   Install driver service (requires admin)\n"
        "  uninstall        Remove driver service\n"
        "  load             Start driver\n"
        "  unload           Stop driver\n"
        "  spoof [flags]    Initialize spoofing (default: all)\n"
        "  status           Show current spoofing status\n"
        "  regen            Regenerate all spoofed identifiers\n"
        "  stop             Shut down spoofing (restore originals)\n"
        "  reset-nic        Restart network adapters (apply MAC changes)\n"
        "  dse-load <drv> <vuln>  Load driver unsigned via DSE bypass\n"
        "  dse-status       Show DSE / test-signing state\n\n"
        "Spoof flags: storage smbios network registry gpu all\n",
        KASS_VERSION_MAJOR, KASS_VERSION_MINOR);
}

static ULONG ParseFlags(int argc, char* argv[], int start)
{
    ULONG flags = 0;
    for (int i = start; i < argc; i++) {
        if (strcmp(argv[i], "storage") == 0)  flags |= KASS_FLAG_STORAGE;
        if (strcmp(argv[i], "smbios") == 0)   flags |= KASS_FLAG_SMBIOS;
        if (strcmp(argv[i], "network") == 0)  flags |= KASS_FLAG_NETWORK;
        if (strcmp(argv[i], "registry") == 0) flags |= KASS_FLAG_REGISTRY;
        if (strcmp(argv[i], "gpu") == 0)      flags |= KASS_FLAG_GPU;
        if (strcmp(argv[i], "all") == 0)      flags  = KASS_FLAG_ALL;
    }
    return flags ? flags : KASS_FLAG_ALL;
}

static void PrintMac(const UCHAR* mac)
{
    std::printf("%02X:%02X:%02X:%02X:%02X:%02X",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void PrintUuid(const UCHAR* uuid)
{
    std::printf(
        "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        uuid[0],uuid[1],uuid[2],uuid[3], uuid[4],uuid[5], uuid[6],uuid[7],
        uuid[8],uuid[9], uuid[10],uuid[11],uuid[12],uuid[13],uuid[14],uuid[15]);
}

static const char* SubStatusStr(ULONG s)
{
    switch (s) {
    case KASS_SUB_ACTIVE:   return "ACTIVE";
    case KASS_SUB_ERROR:    return "ERROR";
    default:                return "inactive";
    }
}

static void PrintStatus(const KASS_STATUS& s)
{
    std::printf("=== Kass Spoofer Status ===\n\n");
    std::printf("  Active:      %s\n", s.Active ? "YES" : "NO");
    std::printf("  Intercepts:  %u\n\n", s.InterceptCount);

    static const char* names[] = {"Storage","SMBIOS","Network","Registry","GPU"};
    for (int i = 0; i < 5; i++)
        std::printf("  %-10s   %s\n", names[i], SubStatusStr(s.SubsystemStatus[i]));

    std::printf("\n--- Spoofed Values ---\n");
    std::printf("  Disk Serial:   %s\n", s.DiskSerial);
    std::printf("  BIOS UUID:     "); PrintUuid(s.BiosUuid); std::printf("\n");
    std::printf("  MAC Address:   "); PrintMac(s.MacAddress); std::printf("\n");
    std::printf("  GPU ID:        %ls\n", s.GpuHardwareId);
    std::printf("  EDID Serial:   0x%08X\n", s.EdidSerial);
    std::printf("  RAM Serial:    %s\n", s.RamSerial);
    std::printf("  NTFS Serial:   0x%016llX\n", s.NtfsSerial);
    std::printf("  Install Date:  %s\n", s.InstallDate);
    std::printf("  Machine GUID:  %s\n", s.MachineGuid);
}

static void ResetNics()
{
    std::printf("[*] Restarting network adapters to apply MAC changes...\n");
    /* Use netsh to disable/enable all physical adapters */
    system("netsh interface set interface \"Ethernet\" admin=disable >nul 2>&1");
    system("netsh interface set interface \"Ethernet\" admin=enable >nul 2>&1");
    system("netsh interface set interface \"Wi-Fi\" admin=disable >nul 2>&1");
    system("netsh interface set interface \"Wi-Fi\" admin=enable >nul 2>&1");
    std::printf("[+] Adapters restarted.\n");
}

int main(int argc, char* argv[])
{
    if (argc < 2) {
        PrintUsage();
        return 1;
    }

    const char* cmd = argv[1];

    if (strcmp(cmd, "install") == 0) {
        if (argc < 3) {
            std::fprintf(stderr, "Usage: kass-loader install <path-to-kass.sys>\n");
            return 1;
        }
        int len = MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, nullptr, 0);
        std::wstring path(len, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, path.data(), len);
        path.resize(len - 1);
        return kass::DriverService::Install(path) ? 0 : 1;
    }

    if (strcmp(cmd, "uninstall") == 0)
        return kass::DriverService::Uninstall() ? 0 : 1;

    if (strcmp(cmd, "load") == 0)
        return kass::DriverService::Start() ? 0 : 1;

    if (strcmp(cmd, "unload") == 0)
        return kass::DriverService::Stop() ? 0 : 1;

    if (strcmp(cmd, "reset-nic") == 0) {
        ResetNics();
        return 0;
    }

    if (strcmp(cmd, "dse-status") == 0) {
        std::printf("=== DSE Status ===\n");
        std::printf("  DSE Enabled:     %s\n",
                    kass::dse::DseBypass::IsDseEnabled() ? "YES" : "NO");
        std::printf("  Test Signing:    %s\n",
                    kass::dse::DseBypass::IsTestSigningOn() ? "ON" : "OFF");
        return 0;
    }

    if (strcmp(cmd, "dse-load") == 0) {
        if (argc < 4) {
            std::fprintf(stderr,
                "Usage: kass-loader dse-load <kass.sys> <vuln-driver.sys>\n\n"
                "Loads kass.sys unsigned by exploiting a vulnerable signed driver\n"
                "to temporarily disable DSE. No test signing needed.\n\n"
                "Supported vuln drivers: iqvw64e.sys, RTCore64.sys\n");
            return 1;
        }
        int len1 = MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, nullptr, 0);
        std::wstring driverPath(len1, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, driverPath.data(), len1);
        driverPath.resize(len1 - 1);

        int len2 = MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, nullptr, 0);
        std::wstring vulnPath(len2, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, vulnPath.data(), len2);
        vulnPath.resize(len2 - 1);

        kass::dse::DseBypass dse;
        if (dse.LoadDriverUnsigned(driverPath, L"KassMonitor", vulnPath)) {
            /* Clean traces of the vulnerable driver from kernel */
            std::printf("[*] Cleaning vulnerable driver traces...\n");
            Sleep(1000);
            kass::DriverComms drv2;
            if (drv2.Open()) {
                if (drv2.CleanTraces())
                    std::printf("[+] PiDDBCacheTable + MmUnloadedDrivers cleaned.\n");
                else
                    std::printf("[!] Trace cleaning failed (driver may not support it).\n");
                drv2.Close();
            }
            return 0;
        }
        return 1;
    }

    /* Commands that need driver communication */
    kass::DriverComms drv;
    if (!drv.Open()) return 1;

    if (strcmp(cmd, "spoof") == 0) {
        ULONG flags = ParseFlags(argc, argv, 2);
        std::printf("[*] Initializing spoof (flags=0x%X)...\n", flags);
        if (drv.Initialize(flags)) {
            std::printf("[+] Spoofing active.\n");
            KASS_STATUS st{};
            if (drv.GetStatus(st)) PrintStatus(st);
        } else {
            std::fprintf(stderr, "[!] Initialize failed (%lu).\n", GetLastError());
            return 1;
        }
    }
    else if (strcmp(cmd, "status") == 0) {
        KASS_STATUS st{};
        if (drv.GetStatus(st)) PrintStatus(st);
        else std::fprintf(stderr, "[!] GetStatus failed.\n");
    }
    else if (strcmp(cmd, "regen") == 0) {
        if (drv.Regenerate()) std::printf("[+] Identifiers regenerated.\n");
        else std::fprintf(stderr, "[!] Regenerate failed.\n");
    }
    else if (strcmp(cmd, "stop") == 0) {
        if (drv.Shutdown()) std::printf("[+] Spoofing stopped, originals restored.\n");
        else std::fprintf(stderr, "[!] Shutdown failed.\n");
    }
    else {
        PrintUsage();
        return 1;
    }

    return 0;
}
