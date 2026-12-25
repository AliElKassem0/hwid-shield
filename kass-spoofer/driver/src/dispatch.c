#include "kass.h"

/* EFI firmware table proxy IOCTL (defined in efi_spoof.c) */
#define IOCTL_KASS_QUERY_FIRMWARE \
    CTL_CODE(KASS_DEVICE_TYPE, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* Trace cleaning IOCTL — called after DSE bypass to remove vuln driver evidence */
#define IOCTL_KASS_CLEAN_TRACES \
    CTL_CODE(KASS_DEVICE_TYPE, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* ================================================================== */
/*  Helpers                                                            */
/* ================================================================== */

static void GenerateSpoofedValues(void)
{
    KassRandomDiskSerial(g_Kass.Spoofed.DiskSerial,
                         sizeof(g_Kass.Spoofed.DiskSerial));
    KassRandomUuid(g_Kass.Spoofed.BiosUuid);
    KassRandomNtfsSerial(&g_Kass.Spoofed.NtfsSerial);
    KassRandomGpuId(g_Kass.Spoofed.GpuHardwareId,
                    sizeof(g_Kass.Spoofed.GpuHardwareId) / sizeof(WCHAR));
    KassRandomEdidSerial(&g_Kass.Spoofed.EdidSerial);
    KassRandomInstallDate(g_Kass.Spoofed.InstallDate,
                          sizeof(g_Kass.Spoofed.InstallDate));
    KassRandomMachineGuid(g_Kass.Spoofed.MachineGuid,
                          sizeof(g_Kass.Spoofed.MachineGuid));

    g_Kass.Spoofed.MacCount = 4;
    for (ULONG i = 0; i < g_Kass.Spoofed.MacCount; i++)
        KassRandomMac(g_Kass.Spoofed.MacAddress[i], i);

    g_Kass.Spoofed.RamCount = 2;
    for (ULONG i = 0; i < g_Kass.Spoofed.RamCount; i++)
        KassRandomRamSerial(g_Kass.Spoofed.RamSerial[i],
                            sizeof(g_Kass.Spoofed.RamSerial[i]), i);
}

/* ================================================================== */
/*  IOCTL handlers (control device only)                               */
/* ================================================================== */

static NTSTATUS HandleInitialize(PIRP Irp, PIO_STACK_LOCATION Stk)
{
    if (Stk->Parameters.DeviceIoControl.InputBufferLength < sizeof(KASS_CONFIG))
        return STATUS_BUFFER_TOO_SMALL;

    PKASS_CONFIG cfg = (PKASS_CONFIG)Irp->AssociatedIrp.SystemBuffer;
    if (cfg->Magic != KASS_MAGIC)
        return STATUS_INVALID_PARAMETER;

    ExAcquireFastMutex(&g_Kass.ConfigLock);

    KassRandomInit(cfg->Seed);
    GenerateSpoofedValues();
    KassTimingInit();

    NTSTATUS st;
    PDRIVER_OBJECT drv = g_Kass.ControlDevice->DriverObject;

    if (cfg->Flags & KASS_FLAG_STORAGE) {
        st = KassStorageInit();
        if (NT_SUCCESS(st)) g_Kass.ActiveFlags |= KASS_FLAG_STORAGE;
    }
    if (cfg->Flags & KASS_FLAG_SMBIOS) {
        st = KassSmbiosInit();
        if (NT_SUCCESS(st)) g_Kass.ActiveFlags |= KASS_FLAG_SMBIOS;
        /* Also patch raw firmware tables in physical memory */
        KassFirmwareInit();
    }
    if (cfg->Flags & KASS_FLAG_NETWORK) {
        st = KassNetworkInit();
        if (NT_SUCCESS(st)) g_Kass.ActiveFlags |= KASS_FLAG_NETWORK;
        KassNdisInit();
    }
    if (cfg->Flags & KASS_FLAG_REGISTRY) {
        st = KassRegistryInit(drv);
        if (NT_SUCCESS(st)) g_Kass.ActiveFlags |= KASS_FLAG_REGISTRY;
    }
    if (cfg->Flags & KASS_FLAG_GPU) {
        st = KassGpuInit();
        if (NT_SUCCESS(st)) g_Kass.ActiveFlags |= KASS_FLAG_GPU;
    }

    /* EFI firmware table interception */
    KassEfiInit();

    /* Anti-detection: hide driver from enumeration */
    KassAntiDetectInit(drv);

    g_Kass.Initialized = TRUE;
    ExReleaseFastMutex(&g_Kass.ConfigLock);
    return STATUS_SUCCESS;
}

static NTSTATUS HandleGetStatus(PIRP Irp, PIO_STACK_LOCATION Stk)
{
    if (Stk->Parameters.DeviceIoControl.OutputBufferLength < sizeof(KASS_STATUS))
        return STATUS_BUFFER_TOO_SMALL;

    PKASS_STATUS s = (PKASS_STATUS)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(s, sizeof(*s));

    s->Active         = g_Kass.Initialized;
    s->Flags          = g_Kass.ActiveFlags;
    s->InterceptCount = (ULONG)InterlockedCompareExchange(&g_Kass.InterceptCount, 0, 0);

    for (ULONG i = 0; i < 5; i++) {
        ULONG bit = 1u << i;
        s->SubsystemStatus[i] = (g_Kass.ActiveFlags & bit) ? KASS_SUB_ACTIVE
                                                            : KASS_SUB_INACTIVE;
    }

    RtlCopyMemory(s->DiskSerial,     g_Kass.Spoofed.DiskSerial,     sizeof(s->DiskSerial));
    RtlCopyMemory(s->MacAddress,     g_Kass.Spoofed.MacAddress[0],  6);
    RtlCopyMemory(s->BiosUuid,       g_Kass.Spoofed.BiosUuid,       16);
    RtlCopyMemory(s->GpuHardwareId,  g_Kass.Spoofed.GpuHardwareId,  sizeof(s->GpuHardwareId));
    s->EdidSerial = g_Kass.Spoofed.EdidSerial;
    RtlCopyMemory(s->RamSerial,      g_Kass.Spoofed.RamSerial[0],   sizeof(s->RamSerial));
    s->NtfsSerial = g_Kass.Spoofed.NtfsSerial;
    RtlCopyMemory(s->InstallDate,    g_Kass.Spoofed.InstallDate,    sizeof(s->InstallDate));
    RtlCopyMemory(s->MachineGuid,    g_Kass.Spoofed.MachineGuid,    sizeof(s->MachineGuid));

    Irp->IoStatus.Information = sizeof(KASS_STATUS);
    return STATUS_SUCCESS;
}

static NTSTATUS HandleRegenerate(void)
{
    ExAcquireFastMutex(&g_Kass.ConfigLock);
    GenerateSpoofedValues();
    ExReleaseFastMutex(&g_Kass.ConfigLock);
    return STATUS_SUCCESS;
}

static NTSTATUS HandleShutdown(void)
{
    ExAcquireFastMutex(&g_Kass.ConfigLock);

    /* Restore anti-detection first (re-link driver in module list) */
    KassAntiDetectShutdown(g_Kass.ControlDevice->DriverObject);
    KassEfiShutdown();

    if (g_Kass.ActiveFlags & KASS_FLAG_GPU)       { KassGpuShutdown();      g_Kass.ActiveFlags &= ~KASS_FLAG_GPU;      }
    if (g_Kass.ActiveFlags & KASS_FLAG_REGISTRY)   { KassRegistryShutdown(); g_Kass.ActiveFlags &= ~KASS_FLAG_REGISTRY; }
    if (g_Kass.ActiveFlags & KASS_FLAG_NETWORK)    { KassNdisShutdown(); KassNetworkShutdown();  g_Kass.ActiveFlags &= ~KASS_FLAG_NETWORK;  }
    if (g_Kass.ActiveFlags & KASS_FLAG_SMBIOS)     { KassFirmwareShutdown(); KassSmbiosShutdown(); g_Kass.ActiveFlags &= ~KASS_FLAG_SMBIOS; }
    if (g_Kass.ActiveFlags & KASS_FLAG_STORAGE)    { KassStorageShutdown();  g_Kass.ActiveFlags &= ~KASS_FLAG_STORAGE;  }
    KassTimingShutdown();

    g_Kass.Initialized = FALSE;
    ExReleaseFastMutex(&g_Kass.ConfigLock);
    return STATUS_SUCCESS;
}

/* ================================================================== */
/*  IRP_MJ_CREATE / IRP_MJ_CLOSE                                      */
/* ================================================================== */

NTSTATUS KassDispatchCreateClose(PDEVICE_OBJECT Dev, PIRP Irp)
{
    if (Dev == g_Kass.ControlDevice) {
        Irp->IoStatus.Status      = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    /* Filter device — forward */
    PKASS_FILTER_EXTENSION ext = (PKASS_FILTER_EXTENSION)Dev->DeviceExtension;
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

/* ================================================================== */
/*  IRP_MJ_DEVICE_CONTROL                                              */
/* ================================================================== */

NTSTATUS KassDispatchIoctl(PDEVICE_OBJECT Dev, PIRP Irp)
{
    /* --- Control device: our own IOCTLs --- */
    if (Dev == g_Kass.ControlDevice) {
        PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(Irp);
        NTSTATUS st;

        switch (stk->Parameters.DeviceIoControl.IoControlCode) {
        case IOCTL_KASS_INITIALIZE:  st = HandleInitialize(Irp, stk); break;
        case IOCTL_KASS_GET_STATUS:  st = HandleGetStatus(Irp, stk);  break;
        case IOCTL_KASS_REGENERATE:  st = HandleRegenerate();          break;
        case IOCTL_KASS_SHUTDOWN:    st = HandleShutdown();            break;
        case IOCTL_KASS_QUERY_FIRMWARE: st = KassEfiHandleFirmwareQuery(Irp, stk); break;
        case IOCTL_KASS_CLEAN_TRACES:  KassCleanVulnDriverTraces(); st = STATUS_SUCCESS; break;
        default:                     st = STATUS_INVALID_DEVICE_REQUEST; break;
        }

        Irp->IoStatus.Status = st;
        if (!NT_SUCCESS(st)) Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return st;
    }

    /* --- Filter device: route to subsystem --- */
    PKASS_FILTER_EXTENSION ext = (PKASS_FILTER_EXTENSION)Dev->DeviceExtension;

    if (ext->Type == KASS_FILTER_STORAGE)
        return KassStorageIoctl(Dev, Irp);

    if (ext->Type == 3 /* KASS_FILTER_NIC */)
        return KassNdisIoctl(Dev, Irp);

    /* Unrecognised filter — forward */
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

/* ================================================================== */
/*  IRP_MJ_PNP                                                        */
/* ================================================================== */

NTSTATUS KassDispatchPnp(PDEVICE_OBJECT Dev, PIRP Irp)
{
    if (Dev == g_Kass.ControlDevice) {
        Irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_NOT_SUPPORTED;
    }

    PKASS_FILTER_EXTENSION ext = (PKASS_FILTER_EXTENSION)Dev->DeviceExtension;

    if (ext->Type == KASS_FILTER_GPU) {
        PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(Irp);
        if (stk->MinorFunction == IRP_MN_QUERY_ID)
            return KassGpuQueryId(Dev, Irp);
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

/* ================================================================== */
/*  IRP_MJ_SYSTEM_CONTROL — WMI queries                               */
/* ================================================================== */

NTSTATUS KassDispatchWmi(PDEVICE_OBJECT Dev, PIRP Irp)
{
    if (Dev == g_Kass.ControlDevice) {
        Irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_NOT_SUPPORTED;
    }

    /* Route to WMI hook for patching hardware data blocks */
    return KassWmiDispatch(Dev, Irp);
}

/* ================================================================== */
/*  Passthrough — everything else                                      */
/* ================================================================== */

NTSTATUS KassDispatchPassthrough(PDEVICE_OBJECT Dev, PIRP Irp)
{
    if (Dev == g_Kass.ControlDevice) {
        Irp->IoStatus.Status      = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    PKASS_FILTER_EXTENSION ext = (PKASS_FILTER_EXTENSION)Dev->DeviceExtension;
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}
