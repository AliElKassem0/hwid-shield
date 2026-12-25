#pragma once

#include <windows.h>
#include <winioctl.h>
#include "ioctl.h"

namespace kass {

class DriverComms {
public:
    DriverComms();
    ~DriverComms();

    bool Open();
    void Close();
    bool IsOpen() const { return m_hDevice != INVALID_HANDLE_VALUE; }

    bool Initialize(ULONG flags, ULONG seed = 0);
    bool GetStatus(KASS_STATUS& status);
    bool Regenerate();
    bool Shutdown();
    bool CleanTraces();

private:
    HANDLE m_hDevice;
    bool SendIoctl(ULONG code, void* inBuf, ULONG inSize,
                   void* outBuf, ULONG outSize, ULONG* bytesOut = nullptr);
};

} // namespace kass
