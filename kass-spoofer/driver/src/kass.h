#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#include <ntddk.h>
#include <ntstrsafe.h>
#include "ioctl.h"

/* ------------------------------------------------------------------ */
/*  Constants                                                          */
/* ------------------------------------------------------------------ */

#define KASS_TAG        'ssaK'
#define KASS_MAX_DISKS  16
#define KASS_MAX_NICS   8
#define KASS_MAX_GPUS   4
#define KASS_MAX_DIMMS  4

/* ------------------------------------------------------------------ */
/*  Filter device extension — shared by storage + GPU filters          */
/* ------------------------------------------------------------------ */

#define KASS_FILTER_STORAGE  1
#define KASS_FILTER_GPU      2

typedef struct _KASS_FILTER_EXTENSION {
    PDEVICE_OBJECT LowerDevice;
    ULONG          Type;
} KASS_FILTER_EXTENSION, *PKASS_FILTER_EXTENSION;

/* ------------------------------------------------------------------ */
/*  Per-subsystem contexts                                             */
/* ------------------------------------------------------------------ */

typedef struct _KASS_STORAGE_CONTEXT {
    PDEVICE_OBJECT FilterDevices[KASS_MAX_DISKS];
    ULONG          DiskCount;
} KASS_STORAGE_CONTEXT;

typedef struct _KASS_NETWORK_CONTEXT {
    struct {
        UCHAR   OriginalMac[6];
        WCHAR   AdapterGuid[40];
        WCHAR   RegistryPath[260];
        BOOLEAN Patched;
    } Nics[KASS_MAX_NICS];
    ULONG NicCount;
} KASS_NETWORK_CONTEXT;

typedef struct _KASS_GPU_CONTEXT {
    PDEVICE_OBJECT FilterDevices[KASS_MAX_GPUS];
    ULONG          GpuCount;
} KASS_GPU_CONTEXT;

/* ------------------------------------------------------------------ */
/*  Global driver state                                                */
/* ------------------------------------------------------------------ */

typedef struct _KASS_GLOBALS {
    PDEVICE_OBJECT  ControlDevice;
    UNICODE_STRING  SymlinkName;
    BOOLEAN         Initialized;
    ULONG           ActiveFlags;
    volatile LONG   InterceptCount;

    /* Generated spoofed values */
    struct {
        CHAR     DiskSerial[64];
        UCHAR    BiosUuid[16];
        UCHAR    MacAddress[KASS_MAX_NICS][6];
        ULONG    MacCount;
        WCHAR    GpuHardwareId[128];
        ULONG    EdidSerial;
        CHAR     RamSerial[KASS_MAX_DIMMS][64];
        ULONG    RamCount;
        LONGLONG NtfsSerial;
        CHAR     InstallDate[16];
        CHAR     MachineGuid[40];
    } Spoofed;

    /* Originals for restoration */
    struct {
        PVOID   SmbiosData;
        ULONG   SmbiosSize;
        BOOLEAN SmbiosPatched;
    } Original;

    /* Subsystem state */
    KASS_STORAGE_CONTEXT*  StorageCtx;
    KASS_NETWORK_CONTEXT*  NetworkCtx;
    KASS_GPU_CONTEXT*      GpuCtx;
    LARGE_INTEGER          RegistryCookie;

    FAST_MUTEX             ConfigLock;
} KASS_GLOBALS;

extern KASS_GLOBALS g_Kass;

/* ------------------------------------------------------------------ */
/*  Randomizer  (random.c)                                             */
/* ------------------------------------------------------------------ */

NTSTATUS KassRandomInit(ULONG Seed);
void     KassRandomShutdown(void);
void     KassRandomBytes(PVOID Buffer, ULONG Length);
void     KassRandomDiskSerial(PCHAR Buf, ULONG Size);
void     KassRandomUuid(PUCHAR Uuid16);
void     KassRandomMac(PUCHAR Mac6, ULONG AdapterIndex);
void     KassRandomGpuId(PWCHAR Buf, ULONG Chars);
void     KassRandomEdidSerial(PULONG Serial);
void     KassRandomRamSerial(PCHAR Buf, ULONG Size, ULONG DimmIndex);
void     KassRandomNtfsSerial(PLONGLONG Serial);
void     KassRandomInstallDate(PCHAR Buf, ULONG Size);
void     KassRandomMachineGuid(PCHAR Buf, ULONG Size);

/* ------------------------------------------------------------------ */
/*  Dispatch  (dispatch.c)                                             */
/* ------------------------------------------------------------------ */

NTSTATUS KassDispatchCreateClose(PDEVICE_OBJECT Dev, PIRP Irp);
NTSTATUS KassDispatchIoctl(PDEVICE_OBJECT Dev, PIRP Irp);
NTSTATUS KassDispatchPnp(PDEVICE_OBJECT Dev, PIRP Irp);
NTSTATUS KassDispatchWmi(PDEVICE_OBJECT Dev, PIRP Irp);
NTSTATUS KassDispatchPassthrough(PDEVICE_OBJECT Dev, PIRP Irp);

/* ------------------------------------------------------------------ */
/*  Subsystems                                                         */
/* ------------------------------------------------------------------ */

/* storage.c */
NTSTATUS KassStorageInit(void);
void     KassStorageShutdown(void);
NTSTATUS KassStorageIoctl(PDEVICE_OBJECT Dev, PIRP Irp);

/* smbios.c */
NTSTATUS KassSmbiosInit(void);
void     KassSmbiosShutdown(void);

/* network.c */
NTSTATUS KassNetworkInit(void);
void     KassNetworkShutdown(void);

/* registry.c */
NTSTATUS KassRegistryInit(PDRIVER_OBJECT DriverObject);
void     KassRegistryShutdown(void);

/* gpu.c */
NTSTATUS KassGpuInit(void);
void     KassGpuShutdown(void);
NTSTATUS KassGpuQueryId(PDEVICE_OBJECT Dev, PIRP Irp);

/* stealth.c */
NTSTATUS KassStealthInit(PDRIVER_OBJECT DriverObject);
void     KassStealthShutdown(void);

/* firmware.c */
NTSTATUS KassFirmwareInit(void);
void     KassFirmwareShutdown(void);

/* timing.c */
NTSTATUS KassTimingInit(void);
void     KassTimingShutdown(void);
void     KassTimingJitter(ULONG Subsystem);

/* ndis_mac.c */
NTSTATUS KassNdisInit(void);
void     KassNdisShutdown(void);
NTSTATUS KassNdisIoctl(PDEVICE_OBJECT Dev, PIRP Irp);

/* wmi_hook.c */
NTSTATUS KassWmiDispatch(PDEVICE_OBJECT Dev, PIRP Irp);

/* antidetect.c */
NTSTATUS KassAntiDetectInit(PDRIVER_OBJECT DriverObject);
void     KassAntiDetectShutdown(PDRIVER_OBJECT DriverObject);
ULONG    KassGetObfuscatedTag(void);
void     KassCleanVulnDriverTraces(void);

/* efi_spoof.c */
NTSTATUS KassEfiInit(void);
void     KassEfiShutdown(void);
NTSTATUS KassEfiHandleFirmwareQuery(PIRP Irp, PIO_STACK_LOCATION Stk);

/* dse.c */
BOOLEAN  KassDseIsDisabled(void);
BOOLEAN  KassDseCheckIntegrity(PDRIVER_OBJECT DriverObject);

/* System information class for DSE check */
#ifndef SYSTEM_CODEINTEGRITY_INFORMATION
typedef struct _SYSTEM_CODEINTEGRITY_INFORMATION {
    ULONG Length;
    ULONG CodeIntegrityOptions;
} SYSTEM_CODEINTEGRITY_INFORMATION;
#endif

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

#ifdef __cplusplus
}
#endif
