#include "kass.h"

/*
 * NDIS-level MAC address spoofing via filter device attachment.
 *
 * Instead of relying on the registry NetworkAddress key (which ACs know
 * to check), we attach filter devices to NIC device objects and intercept
 * IOCTL_NDIS_QUERY_GLOBAL_STATS. This catches:
 *
 *   OID_802_3_CURRENT_ADDRESS    — current MAC the adapter reports
 *   OID_802_3_PERMANENT_ADDRESS  — hardware-burned MAC (most important)
 *   OID_GEN_CURRENT_MAC_ADDRESS  — NDIS 6.x generic MAC query
 *
 * This operates at the NDIS device object level, below where most ACs
 * query, and doesn't depend on adapter restart to take effect.
 */

/* NDIS IOCTL and OID definitions (we define locally to avoid header deps) */
#define IOCTL_NDIS_QUERY_GLOBAL_STATS  0x00170002u

#define OID_802_3_CURRENT_ADDRESS      0x01010102u
#define OID_802_3_PERMANENT_ADDRESS    0x01010101u
#define OID_GEN_CURRENT_MAC_ADDRESS    0x01010206u
#define OID_GEN_PERMANENT_MAC_ADDRESS  0x01010207u

/* Filter extension for NIC devices */
#define KASS_FILTER_NIC   3

typedef struct _KASS_NIC_FILTER_CONTEXT {
    PDEVICE_OBJECT FilterDevices[KASS_MAX_NICS];
    ULONG          NicCount;
} KASS_NIC_FILTER_CONTEXT;

static KASS_NIC_FILTER_CONTEXT* g_NicFilterCtx = NULL;

/* ------------------------------------------------------------------ */
/*  Completion routine — patches MAC in query response                 */
/* ------------------------------------------------------------------ */

static NTSTATUS NdisQueryCompletion(
    PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    if (!NT_SUCCESS(Irp->IoStatus.Status))
        return STATUS_SUCCESS;

    PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioctl = stk->Parameters.DeviceIoControl.IoControlCode;

    if (ioctl != IOCTL_NDIS_QUERY_GLOBAL_STATS)
        return STATUS_SUCCESS;

    /* The input buffer contains the OID as a ULONG */
    ULONG oid = 0;
    if (Irp->AssociatedIrp.SystemBuffer &&
        stk->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG)) {
        oid = *(ULONG*)Irp->AssociatedIrp.SystemBuffer;
    }

    /* Only intercept MAC address queries */
    if (oid != OID_802_3_CURRENT_ADDRESS &&
        oid != OID_802_3_PERMANENT_ADDRESS &&
        oid != OID_GEN_CURRENT_MAC_ADDRESS &&
        oid != OID_GEN_PERMANENT_MAC_ADDRESS)
        return STATUS_SUCCESS;

    /* Output is a 6-byte MAC address */
    ULONG outLen = (ULONG)Irp->IoStatus.Information;
    if (outLen >= 6 && Irp->AssociatedIrp.SystemBuffer) {
        /* Patch with spoofed MAC (use first adapter's MAC) */
        PUCHAR mac = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;

        /* Determine which adapter this is based on the filter device */
        ULONG adapterIdx = 0;
        for (ULONG i = 0; i < g_NicFilterCtx->NicCount; i++) {
            if (g_NicFilterCtx->FilterDevices[i] == DeviceObject) {
                adapterIdx = i;
                break;
            }
        }

        PUCHAR spoofedMac = (adapterIdx < g_Kass.Spoofed.MacCount)
            ? g_Kass.Spoofed.MacAddress[adapterIdx]
            : g_Kass.Spoofed.MacAddress[0];

        RtlCopyMemory(mac, spoofedMac, 6);
        InterlockedIncrement(&g_Kass.InterceptCount);
    }

    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/*  Filter dispatch for NIC IOCTL                                      */
/* ------------------------------------------------------------------ */

NTSTATUS KassNdisIoctl(PDEVICE_OBJECT Dev, PIRP Irp)
{
    PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioctl = stk->Parameters.DeviceIoControl.IoControlCode;
    PKASS_FILTER_EXTENSION ext = (PKASS_FILTER_EXTENSION)Dev->DeviceExtension;

    if (ioctl == IOCTL_NDIS_QUERY_GLOBAL_STATS) {
        /* Check if this is a MAC address OID */
        ULONG oid = 0;
        if (Irp->AssociatedIrp.SystemBuffer &&
            stk->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG)) {
            oid = *(ULONG*)Irp->AssociatedIrp.SystemBuffer;
        }

        if (oid == OID_802_3_CURRENT_ADDRESS ||
            oid == OID_802_3_PERMANENT_ADDRESS ||
            oid == OID_GEN_CURRENT_MAC_ADDRESS ||
            oid == OID_GEN_PERMANENT_MAC_ADDRESS) {

            IoCopyCurrentIrpStackLocationToNext(Irp);
            IoSetCompletionRoutine(Irp, NdisQueryCompletion, NULL,
                                   TRUE, FALSE, FALSE);
            return IoCallDriver(ext->LowerDevice, Irp);
        }
    }

    /* Forward everything else */
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

/* ------------------------------------------------------------------ */
/*  Enumerate and attach to NIC device objects                         */
/* ------------------------------------------------------------------ */

/*
 * NIC devices are under \Device\{GUID} names. We enumerate them from
 * the registry network adapter class and open each device.
 */

#define NIC_CLASS_GUID_W L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}"

static NTSTATUS AttachToNicDevices(void)
{
    UNICODE_STRING classPath;
    RtlInitUnicodeString(&classPath, NIC_CLASS_GUID_W);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &classPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hClassKey;
    NTSTATUS st = ZwOpenKey(&hClassKey, KEY_READ, &oa);
    if (!NT_SUCCESS(st)) return st;

    ULONG index = 0;
    UCHAR keyInfoBuf[512];

    while (g_NicFilterCtx->NicCount < KASS_MAX_NICS) {
        ULONG resultLen = 0;
        st = ZwEnumerateKey(hClassKey, index++, KeyBasicInformation,
                            keyInfoBuf, sizeof(keyInfoBuf), &resultLen);
        if (!NT_SUCCESS(st)) break;

        PKEY_BASIC_INFORMATION kbi = (PKEY_BASIC_INFORMATION)keyInfoBuf;

        /* Build subkey path and read NetCfgInstanceId */
        WCHAR subPath[400];
        RtlStringCbPrintfW(subPath, sizeof(subPath),
            NIC_CLASS_GUID_W L"\\%.*ls",
            (int)(kbi->NameLength / sizeof(WCHAR)), kbi->Name);

        UNICODE_STRING subPathStr;
        RtlInitUnicodeString(&subPathStr, subPath);

        OBJECT_ATTRIBUTES subOa;
        InitializeObjectAttributes(&subOa, &subPathStr,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

        HANDLE hSub;
        st = ZwOpenKey(&hSub, KEY_READ, &subOa);
        if (!NT_SUCCESS(st)) continue;

        /* Read NetCfgInstanceId to get the device GUID */
        UNICODE_STRING guidName;
        RtlInitUnicodeString(&guidName, L"NetCfgInstanceId");

        UCHAR valBuf[256];
        ULONG valLen = 0;
        st = ZwQueryValueKey(hSub, &guidName, KeyValuePartialInformation,
                             valBuf, sizeof(valBuf), &valLen);
        ZwClose(hSub);

        if (!NT_SUCCESS(st)) continue;

        PKEY_VALUE_PARTIAL_INFORMATION pvi = (PKEY_VALUE_PARTIAL_INFORMATION)valBuf;
        if (pvi->Type != REG_SZ || pvi->DataLength < 10) continue;

        /* Build device name: \Device\{GUID} */
        WCHAR devName[128];
        RtlStringCbPrintfW(devName, sizeof(devName),
            L"\\Device\\%.*ls",
            (int)(pvi->DataLength / sizeof(WCHAR) - 1), (WCHAR*)pvi->Data);

        UNICODE_STRING uDevName;
        RtlInitUnicodeString(&uDevName, devName);

        PFILE_OBJECT fileObj;
        PDEVICE_OBJECT nicDev;
        st = IoGetDeviceObjectPointer(&uDevName, FILE_READ_ATTRIBUTES,
                                      &fileObj, &nicDev);
        if (!NT_SUCCESS(st)) continue;

        /* Create filter device */
        PDEVICE_OBJECT filterDev;
        st = IoCreateDevice(
            g_Kass.ControlDevice->DriverObject,
            sizeof(KASS_FILTER_EXTENSION),
            NULL,
            nicDev->DeviceType,
            nicDev->Characteristics,
            FALSE,
            &filterDev);

        if (!NT_SUCCESS(st)) {
            ObDereferenceObject(fileObj);
            continue;
        }

        PKASS_FILTER_EXTENSION ext =
            (PKASS_FILTER_EXTENSION)filterDev->DeviceExtension;
        ext->Type = KASS_FILTER_NIC;

        ext->LowerDevice = IoAttachDeviceToDeviceStack(filterDev, nicDev);
        if (!ext->LowerDevice) {
            IoDeleteDevice(filterDev);
            ObDereferenceObject(fileObj);
            continue;
        }

        filterDev->Flags |= nicDev->Flags &
            (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE);
        filterDev->Flags &= ~DO_DEVICE_INITIALIZING;

        g_NicFilterCtx->FilterDevices[g_NicFilterCtx->NicCount++] = filterDev;
        ObDereferenceObject(fileObj);
    }

    ZwClose(hClassKey);
    return g_NicFilterCtx->NicCount > 0 ? STATUS_SUCCESS
                                        : STATUS_DEVICE_NOT_CONNECTED;
}

/* ------------------------------------------------------------------ */
/*  Init / Shutdown                                                    */
/* ------------------------------------------------------------------ */

NTSTATUS KassNdisInit(void)
{
    g_NicFilterCtx = (KASS_NIC_FILTER_CONTEXT*)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(KASS_NIC_FILTER_CONTEXT), KASS_TAG);
    if (!g_NicFilterCtx) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(g_NicFilterCtx, sizeof(KASS_NIC_FILTER_CONTEXT));

    NTSTATUS st = AttachToNicDevices();
    if (!NT_SUCCESS(st)) {
        ExFreePoolWithTag(g_NicFilterCtx, KASS_TAG);
        g_NicFilterCtx = NULL;
    }
    return st;
}

void KassNdisShutdown(void)
{
    if (!g_NicFilterCtx) return;

    for (ULONG i = 0; i < g_NicFilterCtx->NicCount; i++) {
        PDEVICE_OBJECT flt = g_NicFilterCtx->FilterDevices[i];
        PKASS_FILTER_EXTENSION ext =
            (PKASS_FILTER_EXTENSION)flt->DeviceExtension;
        IoDetachDevice(ext->LowerDevice);
        IoDeleteDevice(flt);
    }

    ExFreePoolWithTag(g_NicFilterCtx, KASS_TAG);
    g_NicFilterCtx = NULL;
}
