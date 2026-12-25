#pragma once

#include <windows.h>
#include <string>

namespace kass {

class DriverService {
public:
    static bool Install(const std::wstring& driverPath,
                        const std::wstring& serviceName = L"KassMonitor");
    static bool Uninstall(const std::wstring& serviceName = L"KassMonitor");
    static bool Start(const std::wstring& serviceName = L"KassMonitor");
    static bool Stop(const std::wstring& serviceName = L"KassMonitor");
    static bool IsRunning(const std::wstring& serviceName = L"KassMonitor");
};

} // namespace kass
