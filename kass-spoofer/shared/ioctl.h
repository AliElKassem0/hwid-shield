#pragma once
/*
 * Kass Spoofer — shared IOCTL definitions (kernel + user mode)
 * Include <ntddk.h> (kernel) or <windows.h> + <winioctl.h> (user) before this.
 */

#define KASS_DEVICE_NAME   L"\\Device\\KassSpoofer"
#define KASS_SYMLINK_NAME  L"\\DosDevices\\KassSpoofer"
#define KASS_WIN32_NAME    L"\\\\.\\KassSpoofer"

#define KASS_DEVICE_TYPE   ((ULONG)0x8000)

#define IOCTL_KASS_INITIALIZE  CTL_CODE(KASS_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_KASS_GET_STATUS  CTL_CODE(KASS_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_KASS_REGENERATE  CTL_CODE(KASS_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_KASS_SHUTDOWN    CTL_CODE(KASS_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define KASS_MAGIC          0x5353414Bu  /* 'KASS' */
#define KASS_VERSION_MAJOR  1
#define KASS_VERSION_MINOR  0

#define KASS_FLAG_STORAGE   (1u << 0)
#define KASS_FLAG_SMBIOS    (1u << 1)
#define KASS_FLAG_NETWORK   (1u << 2)
#define KASS_FLAG_REGISTRY  (1u << 3)
#define KASS_FLAG_GPU       (1u << 4)
#define KASS_FLAG_ALL       0x1Fu

#define KASS_SUB_INACTIVE   0u
#define KASS_SUB_ACTIVE     1u
#define KASS_SUB_ERROR      2u

#pragma pack(push, 1)

typedef struct _KASS_CONFIG {
    ULONG  Magic;
    ULONG  Version;
    ULONG  Flags;      /* KASS_FLAG_* bitmask */
    ULONG  Seed;       /* 0 = system entropy   */
} KASS_CONFIG, *PKASS_CONFIG;

typedef struct _KASS_STATUS {
    ULONG    Active;
    ULONG    Flags;
    ULONG    SubsystemStatus[5];   /* 0=storage 1=smbios 2=network 3=registry 4=gpu */
    ULONG    InterceptCount;
    CHAR     DiskSerial[64];
    UCHAR    MacAddress[6];
    UCHAR    _Pad0[2];
    UCHAR    BiosUuid[16];
    WCHAR    GpuHardwareId[128];
    ULONG    EdidSerial;
    CHAR     RamSerial[64];
    LONGLONG NtfsSerial;
    CHAR     InstallDate[16];
    CHAR     MachineGuid[40];
} KASS_STATUS, *PKASS_STATUS;

#pragma pack(pop)
