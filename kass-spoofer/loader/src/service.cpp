#include "service.h"
#include <cstdio>

namespace kass {

bool DriverService::Install(const std::wstring& driverPath,
                            const std::wstring& serviceName)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        std::fprintf(stderr, "[!] OpenSCManager failed (%lu). Run as Administrator.\n",
                     GetLastError());
        return false;
    }

    SC_HANDLE svc = CreateServiceW(
        scm, serviceName.c_str(),
        L"System Hardware Monitor",
        SERVICE_ALL_ACCESS,
        SERVICE_KERNEL_DRIVER,
        SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL,
        driverPath.c_str(),
        nullptr, nullptr, nullptr, nullptr, nullptr);

    if (!svc) {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            std::fprintf(stderr, "[*] Service already exists.\n");
            CloseServiceHandle(scm);
            return true;
        }
        std::fprintf(stderr, "[!] CreateService failed (%lu).\n", err);
        CloseServiceHandle(scm);
        return false;
    }

    std::printf("[+] Driver service installed.\n");
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
}

bool DriverService::Uninstall(const std::wstring& serviceName)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return false;

    SC_HANDLE svc = OpenServiceW(scm, serviceName.c_str(), SERVICE_ALL_ACCESS);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }

    /* Stop first if running */
    SERVICE_STATUS status{};
    ControlService(svc, SERVICE_CONTROL_STOP, &status);

    BOOL ok = DeleteService(svc);
    if (ok) std::printf("[+] Driver service removed.\n");
    else    std::fprintf(stderr, "[!] DeleteService failed (%lu).\n", GetLastError());

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

bool DriverService::Start(const std::wstring& serviceName)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;

    SC_HANDLE svc = OpenServiceW(scm, serviceName.c_str(), SERVICE_START);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }

    BOOL ok = StartServiceW(svc, 0, nullptr);
    if (!ok && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) ok = TRUE;

    if (ok) std::printf("[+] Driver started.\n");
    else    std::fprintf(stderr, "[!] StartService failed (%lu).\n", GetLastError());

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

bool DriverService::Stop(const std::wstring& serviceName)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;

    SC_HANDLE svc = OpenServiceW(scm, serviceName.c_str(), SERVICE_STOP);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }

    SERVICE_STATUS status{};
    BOOL ok = ControlService(svc, SERVICE_CONTROL_STOP, &status);
    if (ok) std::printf("[+] Driver stopped.\n");

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

bool DriverService::IsRunning(const std::wstring& serviceName)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;

    SC_HANDLE svc = OpenServiceW(scm, serviceName.c_str(), SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }

    SERVICE_STATUS status{};
    BOOL ok = QueryServiceStatus(svc, &status);

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    return ok && status.dwCurrentState == SERVICE_RUNNING;
}

} // namespace kass
