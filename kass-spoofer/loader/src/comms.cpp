#include "comms.h"
#include <cstdio>

namespace kass {

DriverComms::DriverComms() : m_hDevice(INVALID_HANDLE_VALUE) {}

DriverComms::~DriverComms() { Close(); }

bool DriverComms::Open()
{
    if (m_hDevice != INVALID_HANDLE_VALUE) return true;

    m_hDevice = CreateFileW(
        KASS_WIN32_NAME,
        GENERIC_READ | GENERIC_WRITE,
        0, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);

    if (m_hDevice == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "[!] Cannot open driver device (error %lu).\n"
                             "    Is the driver loaded? Run: sc start KassMonitor\n",
                     GetLastError());
        return false;
    }
    return true;
}

void DriverComms::Close()
{
    if (m_hDevice != INVALID_HANDLE_VALUE) {
        CloseHandle(m_hDevice);
        m_hDevice = INVALID_HANDLE_VALUE;
    }
}

bool DriverComms::SendIoctl(ULONG code, void* inBuf, ULONG inSize,
                            void* outBuf, ULONG outSize, ULONG* bytesOut)
{
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(m_hDevice, code,
                              inBuf, inSize, outBuf, outSize,
                              &returned, nullptr);
    if (bytesOut) *bytesOut = returned;
    return ok != FALSE;
}

bool DriverComms::Initialize(ULONG flags, ULONG seed)
{
    KASS_CONFIG cfg{};
    cfg.Magic   = KASS_MAGIC;
    cfg.Version = (KASS_VERSION_MAJOR << 16) | KASS_VERSION_MINOR;
    cfg.Flags   = flags;
    cfg.Seed    = seed;

    return SendIoctl(IOCTL_KASS_INITIALIZE, &cfg, sizeof(cfg), nullptr, 0);
}

bool DriverComms::GetStatus(KASS_STATUS& status)
{
    ULONG bytes = 0;
    return SendIoctl(IOCTL_KASS_GET_STATUS, nullptr, 0,
                     &status, sizeof(status), &bytes);
}

bool DriverComms::Regenerate()
{
    return SendIoctl(IOCTL_KASS_REGENERATE, nullptr, 0, nullptr, 0);
}

bool DriverComms::Shutdown()
{
    return SendIoctl(IOCTL_KASS_SHUTDOWN, nullptr, 0, nullptr, 0);
}

bool DriverComms::CleanTraces()
{
    #define IOCTL_KASS_CLEAN_TRACES \
        CTL_CODE(KASS_DEVICE_TYPE, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)
    return SendIoctl(IOCTL_KASS_CLEAN_TRACES, nullptr, 0, nullptr, 0);
}

} // namespace kass
