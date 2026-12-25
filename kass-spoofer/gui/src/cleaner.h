#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <functional>

namespace kass {

struct CleanerCategory {
    const wchar_t* name;
    const wchar_t* description;
    bool           enabled;
    bool           dangerous;
};

struct CleanerResult {
    std::wstring category;
    int          itemsCleaned;
    bool         success;
    std::wstring detail;
};

typedef std::function<void(const wchar_t* status, int percent)> ProgressCallback;

class SystemCleaner {
public:
    static std::vector<CleanerCategory> GetCategories();

    static std::vector<CleanerResult> RunClean(
        const std::vector<bool>& enabledCategories,
        ProgressCallback progress);

    /* Individual cleaners */
    static CleanerResult CleanRegistryTraces(ProgressCallback progress);
    static CleanerResult CleanTempFiles(ProgressCallback progress);
    static CleanerResult CleanEventLogs(ProgressCallback progress);
    static CleanerResult CleanPrefetch(ProgressCallback progress);
    static CleanerResult CleanDnsCache(ProgressCallback progress);
    static CleanerResult CleanUsnJournal(ProgressCallback progress);
    static CleanerResult CleanWmiRepository(ProgressCallback progress);
    static CleanerResult CleanShadowCopies(ProgressCallback progress);

    /* Gather original hardware IDs (before spoofing) */
    struct HardwareIds {
        char     diskSerial[64];
        char     biosUuid[48];
        char     macAddress[20];
        wchar_t  gpuId[128];
        char     edidSerial[16];
        char     ramSerial[64];
        char     ntfsSerial[20];
        char     installDate[16];
        char     machineGuid[40];
    };

    static HardwareIds ReadOriginalIds();
};

} // namespace kass
