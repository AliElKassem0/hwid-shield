#include "cleaner.h"
#include <cstdio>
#include <shlobj.h>
#include <winreg.h>

#pragma comment(lib, "advapi32.lib")

namespace kass {

std::vector<CleanerCategory> SystemCleaner::GetCategories()
{
    return {
        { L"Registry Traces",     L"EAC, BattlEye, Vanguard cached HWIDs and fingerprints",  true,  false },
        { L"Temporary Files",     L"Anti-cheat temp folders, cache data, crash dumps",        true,  false },
        { L"Event Logs",          L"System/Application logs containing hardware references",   true,  false },
        { L"Prefetch Data",       L"Windows prefetch files for AC executables",                true,  false },
        { L"DNS Cache",           L"Cached DNS lookups to AC validation servers",              true,  false },
        { L"USN Journal",         L"NTFS change journal entries (tracks file changes)",        false, false },
        { L"WMI Repository",      L"Rebuild WMI to clear cached hardware query data",         false, false },
        { L"Volume Shadow Copies",L"Removes ALL restore points \x26A0 irreversible",          false, true  },
    };
}

/* ------------------------------------------------------------------ */
/*  Helper: delete registry key tree                                   */
/* ------------------------------------------------------------------ */

static int DeleteRegTree(HKEY root, const wchar_t* subkey)
{
    HKEY hk;
    if (RegOpenKeyExW(root, subkey, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return 0;
    RegCloseKey(hk);
    if (RegDeleteTreeW(root, subkey) == ERROR_SUCCESS)
        return 1;
    return 0;
}

static int DeleteRegValue(HKEY root, const wchar_t* subkey, const wchar_t* value)
{
    HKEY hk;
    if (RegOpenKeyExW(root, subkey, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return 0;
    LSTATUS st = RegDeleteValueW(hk, value);
    RegCloseKey(hk);
    return (st == ERROR_SUCCESS) ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/*  Helper: recursive directory deletion                               */
/* ------------------------------------------------------------------ */

static int DeleteDirectoryContents(const wchar_t* dir)
{
    wchar_t pattern[MAX_PATH];
    wsprintfW(pattern, L"%s\\*", dir);

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return 0;

    int count = 0;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;

        wchar_t fullPath[MAX_PATH];
        wsprintfW(fullPath, L"%s\\%s", dir, fd.cFileName);

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            DeleteDirectoryContents(fullPath);
            RemoveDirectoryW(fullPath);
        } else {
            SetFileAttributesW(fullPath, FILE_ATTRIBUTE_NORMAL);
            if (DeleteFileW(fullPath)) count++;
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
    return count;
}

/* ------------------------------------------------------------------ */
/*  1. Registry Traces                                                 */
/* ------------------------------------------------------------------ */

CleanerResult SystemCleaner::CleanRegistryTraces(ProgressCallback progress)
{
    int cleaned = 0;
    progress(L"Cleaning EasyAntiCheat registry...", 10);

    /* EasyAntiCheat */
    cleaned += DeleteRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\EasyAntiCheat");
    cleaned += DeleteRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat");
    cleaned += DeleteRegTree(HKEY_CURRENT_USER, L"SOFTWARE\\EasyAntiCheat");

    progress(L"Cleaning BattlEye registry...", 30);

    /* BattlEye */
    cleaned += DeleteRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\BattlEye");
    cleaned += DeleteRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\BattlEye");

    progress(L"Cleaning Vanguard registry...", 50);

    /* Riot Vanguard */
    cleaned += DeleteRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Riot Vanguard");
    cleaned += DeleteRegValue(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\vgc", L"ImagePath");
    cleaned += DeleteRegValue(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\vgk", L"ImagePath");

    progress(L"Cleaning HWID cache entries...", 70);

    /* Windows telemetry / HWID caches */
    cleaned += DeleteRegValue(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId");
    cleaned += DeleteRegValue(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\DiagTrack",
        L"MachineId");

    /* Game-specific HWID caches */
    cleaned += DeleteRegTree(HKEY_CURRENT_USER, L"SOFTWARE\\Valve\\Steam\\HWID");
    cleaned += DeleteRegTree(HKEY_CURRENT_USER, L"SOFTWARE\\Epic Games\\HWID");

    progress(L"Registry traces cleaned.", 100);

    return { L"Registry Traces", cleaned, true,
             std::to_wstring(cleaned) + L" registry entries removed" };
}

/* ------------------------------------------------------------------ */
/*  2. Temporary Files                                                 */
/* ------------------------------------------------------------------ */

CleanerResult SystemCleaner::CleanTempFiles(ProgressCallback progress)
{
    int cleaned = 0;
    wchar_t path[MAX_PATH];

    progress(L"Cleaning EAC temp files...", 15);

    /* EasyAntiCheat cache */
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, path))) {
        wchar_t eacPath[MAX_PATH];
        wsprintfW(eacPath, L"%s\\EasyAntiCheat", path);
        cleaned += DeleteDirectoryContents(eacPath);
    }

    /* ProgramData paths */
    cleaned += DeleteDirectoryContents(L"C:\\ProgramData\\EasyAntiCheat");
    cleaned += DeleteDirectoryContents(L"C:\\ProgramData\\BattlEye");

    progress(L"Cleaning game crash dumps...", 40);

    /* Temp folder AC artifacts */
    if (GetTempPathW(MAX_PATH, path)) {
        wchar_t searchPath[MAX_PATH];
        wsprintfW(searchPath, L"%sEasyAntiCheat*", path);

        WIN32_FIND_DATAW fd;
        HANDLE hFind = FindFirstFileW(searchPath, &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                wchar_t fullPath[MAX_PATH];
                wsprintfW(fullPath, L"%s%s", path, fd.cFileName);
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                    cleaned += DeleteDirectoryContents(fullPath);
                else if (DeleteFileW(fullPath))
                    cleaned++;
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
    }

    progress(L"Cleaning Vanguard logs...", 70);

    /* Riot Vanguard logs */
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES, NULL, 0, path))) {
        wchar_t vgcPath[MAX_PATH];
        wsprintfW(vgcPath, L"%s\\Riot Vanguard\\Logs", path);
        cleaned += DeleteDirectoryContents(vgcPath);
    }

    progress(L"Temp files cleaned.", 100);

    return { L"Temporary Files", cleaned, true,
             std::to_wstring(cleaned) + L" files removed" };
}

/* ------------------------------------------------------------------ */
/*  3. Event Logs                                                      */
/* ------------------------------------------------------------------ */

CleanerResult SystemCleaner::CleanEventLogs(ProgressCallback progress)
{
    int cleaned = 0;

    progress(L"Clearing System event log...", 25);
    HANDLE hLog = OpenEventLogW(NULL, L"System");
    if (hLog) { if (ClearEventLogW(hLog, NULL)) cleaned++; CloseEventLog(hLog); }

    progress(L"Clearing Application event log...", 50);
    hLog = OpenEventLogW(NULL, L"Application");
    if (hLog) { if (ClearEventLogW(hLog, NULL)) cleaned++; CloseEventLog(hLog); }

    progress(L"Clearing Security event log...", 75);
    hLog = OpenEventLogW(NULL, L"Security");
    if (hLog) { if (ClearEventLogW(hLog, NULL)) cleaned++; CloseEventLog(hLog); }

    progress(L"Event logs cleared.", 100);

    return { L"Event Logs", cleaned, true,
             std::to_wstring(cleaned) + L" event logs cleared" };
}

/* ------------------------------------------------------------------ */
/*  4. Prefetch                                                        */
/* ------------------------------------------------------------------ */

CleanerResult SystemCleaner::CleanPrefetch(ProgressCallback progress)
{
    int cleaned = 0;
    progress(L"Scanning prefetch directory...", 20);

    const wchar_t* prefetchDir = L"C:\\Windows\\Prefetch";
    /* Only delete AC-related prefetch files */
    const wchar_t* patterns[] = {
        L"EASYANTICHEAT", L"BATTLEYE", L"BESERVICE", L"BECLIENT",
        L"VANGUARD", L"VGC", L"VGK", L"FACEIT", L"ESEA",
        NULL
    };

    wchar_t searchPath[MAX_PATH];
    wsprintfW(searchPath, L"%s\\*.pf", prefetchDir);

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(searchPath, &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            for (int i = 0; patterns[i]; i++) {
                wchar_t upper[MAX_PATH];
                wcscpy_s(upper, fd.cFileName);
                _wcsupr_s(upper);
                if (wcsstr(upper, patterns[i])) {
                    wchar_t fullPath[MAX_PATH];
                    wsprintfW(fullPath, L"%s\\%s", prefetchDir, fd.cFileName);
                    if (DeleteFileW(fullPath)) cleaned++;
                    break;
                }
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }

    progress(L"Prefetch cleaned.", 100);

    return { L"Prefetch Data", cleaned, true,
             std::to_wstring(cleaned) + L" prefetch files removed" };
}

/* ------------------------------------------------------------------ */
/*  5. DNS Cache                                                       */
/* ------------------------------------------------------------------ */

CleanerResult SystemCleaner::CleanDnsCache(ProgressCallback progress)
{
    progress(L"Flushing DNS cache...", 50);
    int ret = _wsystem(L"ipconfig /flushdns >nul 2>&1");
    progress(L"Flushing ARP cache...", 75);
    _wsystem(L"netsh interface ip delete arpcache >nul 2>&1");
    progress(L"Network caches flushed.", 100);

    return { L"DNS Cache", ret == 0 ? 2 : 1, true, L"DNS and ARP caches flushed" };
}

/* ------------------------------------------------------------------ */
/*  6. USN Journal                                                     */
/* ------------------------------------------------------------------ */

CleanerResult SystemCleaner::CleanUsnJournal(ProgressCallback progress)
{
    progress(L"Deleting USN journal on C:...", 50);
    int ret = _wsystem(L"fsutil usn deletejournal /d C: >nul 2>&1");
    progress(L"Recreating USN journal...", 80);
    _wsystem(L"fsutil usn createjournal C: >nul 2>&1");
    progress(L"USN journal reset.", 100);

    return { L"USN Journal", 1, ret == 0, L"USN journal deleted and recreated" };
}

/* ------------------------------------------------------------------ */
/*  7. WMI Repository                                                  */
/* ------------------------------------------------------------------ */

CleanerResult SystemCleaner::CleanWmiRepository(ProgressCallback progress)
{
    progress(L"Stopping WMI service...", 20);
    _wsystem(L"net stop winmgmt /y >nul 2>&1");

    progress(L"Rebuilding WMI repository...", 50);
    _wsystem(L"winmgmt /resetrepository >nul 2>&1");

    progress(L"Restarting WMI service...", 80);
    _wsystem(L"net start winmgmt >nul 2>&1");

    progress(L"WMI repository rebuilt.", 100);

    return { L"WMI Repository", 1, true, L"WMI repository rebuilt from scratch" };
}

/* ------------------------------------------------------------------ */
/*  8. Volume Shadow Copies                                            */
/* ------------------------------------------------------------------ */

CleanerResult SystemCleaner::CleanShadowCopies(ProgressCallback progress)
{
    progress(L"Deleting all shadow copies...", 50);
    int ret = _wsystem(L"vssadmin delete shadows /all /quiet >nul 2>&1");
    progress(L"Shadow copies deleted.", 100);

    return { L"Volume Shadow Copies", 1, ret == 0,
             L"All volume shadow copies removed" };
}

/* ------------------------------------------------------------------ */
/*  Run selected cleaners                                              */
/* ------------------------------------------------------------------ */

std::vector<CleanerResult> SystemCleaner::RunClean(
    const std::vector<bool>& enabled, ProgressCallback progress)
{
    std::vector<CleanerResult> results;

    typedef CleanerResult(*CleanFunc)(ProgressCallback);
    CleanFunc funcs[] = {
        CleanRegistryTraces, CleanTempFiles, CleanEventLogs,
        CleanPrefetch, CleanDnsCache, CleanUsnJournal,
        CleanWmiRepository, CleanShadowCopies
    };

    int total = 0;
    for (size_t i = 0; i < enabled.size() && i < 8; i++)
        if (enabled[i]) total++;

    int done = 0;
    for (size_t i = 0; i < enabled.size() && i < 8; i++) {
        if (!enabled[i]) continue;
        int basePercent = (done * 100) / (total > 0 ? total : 1);
        auto subProgress = [&progress, basePercent, total](const wchar_t* msg, int pct) {
            int overall = basePercent + (pct / (total > 0 ? total : 1));
            progress(msg, overall > 100 ? 100 : overall);
        };
        results.push_back(funcs[i](subProgress));
        done++;
    }

    progress(L"All cleaning complete.", 100);
    return results;
}

/* ------------------------------------------------------------------ */
/*  Read original hardware IDs from Windows                            */
/* ------------------------------------------------------------------ */

SystemCleaner::HardwareIds SystemCleaner::ReadOriginalIds()
{
    HardwareIds ids = {};

    /* Machine GUID */
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        char buf[64] = {};
        DWORD sz = sizeof(buf);
        DWORD type = 0;
        if (RegQueryValueExA(hk, "MachineGuid", NULL, &type,
                             (LPBYTE)buf, &sz) == ERROR_SUCCESS)
            strncpy_s(ids.machineGuid, buf, sizeof(ids.machineGuid) - 1);
        RegCloseKey(hk);
    }

    /* Install Date */
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        DWORD installDate = 0, sz = sizeof(installDate), type = 0;
        if (RegQueryValueExW(hk, L"InstallDate", NULL, &type,
                             (LPBYTE)&installDate, &sz) == ERROR_SUCCESS)
            sprintf_s(ids.installDate, "%u", installDate);
        RegCloseKey(hk);
    }

    strcpy_s(ids.diskSerial, "(read from WMI at runtime)");
    strcpy_s(ids.biosUuid, "(read from firmware table)");
    strcpy_s(ids.macAddress, "(read from adapter)");
    wcscpy_s(ids.gpuId, L"(read from device manager)");
    strcpy_s(ids.edidSerial, "(EDID data)");
    strcpy_s(ids.ramSerial, "(SMBIOS Type 17)");
    strcpy_s(ids.ntfsSerial, "(NTFS volume)");

    return ids;
}

} // namespace kass
