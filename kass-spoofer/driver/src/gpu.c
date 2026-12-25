#include "kass.h"

/*
 * GPU hardware ID spoofing via device stack filter.
 *
 * Attaches to GPU device objects and intercepts IRP_MN_QUERY_ID
 * (BusQueryHardwareIDs, BusQueryDeviceID). Replaces the PCI hardware
 * ID string in the IRP completion so all callers see the spoofed GPU.
 */

/* Display adapter setup class GUID */
static const WCHAR GPU_CLASS_GUID[] =
    L"\\Device\\";   /* We enumerate via registry instead */

static const WCHAR GPU_ENUM_PATH[] =
    L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Enum\\PCI";

/* ------------------------------------------------------------------ */
/*  Completion routine for IRP_MN_QUERY_ID                             */
/* ------------------------------------------------------------------ */

static NTSTATUS GpuQueryIdCompletion(
    PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    if (!NT_SUCCESS(Irp->IoStatus.Status))
        return STATUS_SUCCESS;

    /* IoStatus.Information points to a MULTI_SZ allocated by the bus driver */
    PWCHAR oldIds = (PWCHAR)Irp->IoStatus.Information;
    if (!oldIds)
        return STATUS_SUCCESS;

    /* Check if this is actually a display adapter (contains VEN_10DE, VEN_1002, or VEN_8086 with display class) */
    BOOLEAN isGpu = FALSE;
    PWCHAR scan = oldIds;
    while (*scan) {
        if (wcsstr(scan, L"VEN_10DE") || wcsstr(scan, L"VEN_1002") ||
            wcsstr(scan, L"VEN_8086")) {
            isGpu = TRUE;
            break;
        }
        scan += wcslen(scan) + 1;
    }
    if (!isGpu)
        return STATUS_SUCCESS;

    /* Allocate new ID buffer with our spoofed hardware ID */
    SIZE_T newLen = wcslen(g_Kass.Spoofed.GpuHardwareId);
    SIZE_T allocSize = (newLen + 2) * sizeof(WCHAR);  /* string + null + multi-sz terminator */

    PWCHAR newIds = (PWCHAR)ExAllocatePoolWithTag(PagedPool, allocSize, KASS_TAG);
    if (!newIds)
        return STATUS_SUCCESS;

    RtlZeroMemory(newIds, allocSize);
    RtlCopyMemory(newIds, g_Kass.Spoofed.GpuHardwareId, newLen * sizeof(WCHAR));
    /* newIds[newLen] = L'\0' — first null (end of string) */
    /* newIds[newLen+1] = L'\0' — second null (end of multi-sz) */

    /* Free the original buffer (allocated by bus driver from PagedPool) */
    ExFreePool(oldIds);

    Irp->IoStatus.Information = (ULONG_PTR)newIds;
    InterlockedIncrement(&g_Kass.InterceptCount);

    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/*  PnP query ID handler (called from dispatch.c)                      */
/* ------------------------------------------------------------------ */

NTSTATUS KassGpuQueryId(PDEVICE_OBJECT Dev, PIRP Irp)
{
    PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(Irp);
    PKASS_FILTER_EXTENSION ext = (PKASS_FILTER_EXTENSION)Dev->DeviceExtension;

    /* Only intercept hardware ID and device ID queries */
    if (stk->Parameters.QueryId.IdType != BusQueryHardwareIDs &&
        stk->Parameters.QueryId.IdType != BusQueryDeviceID) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(ext->LowerDevice, Irp);
    }

    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, GpuQueryIdCompletion, NULL,
                           TRUE, FALSE, FALSE);
    return IoCallDriver(ext->LowerDevice, Irp);
}

/* ------------------------------------------------------------------ */
/*  Init: find and attach to GPU device objects                        */
/* ------------------------------------------------------------------ */

NTSTATUS KassGpuInit(void)
{
    g_Kass.GpuCtx = (KASS_GPU_CONTEXT*)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(KASS_GPU_CONTEXT), KASS_TAG);
    if (!g_Kass.GpuCtx) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(g_Kass.GpuCtx, sizeof(KASS_GPU_CONTEXT));

    /*
     * Enumerate display adapters.
     * We look for device objects whose hardware IDs contain known GPU vendor IDs.
     * Walk \\Device\\Video0, Video1, etc. which are symbolic links to the GPU PDOs.
     */
    for (ULONG i = 0; i < KASS_MAX_GPUS; i++) {
        WCHAR devName[64];
        RtlStringCbPrintfW(devName, sizeof(devName), L"\\Device\\Video%u", i);

        UNICODE_STRING uDevName;
        RtlInitUnicodeString(&uDevName, devName);

        PFILE_OBJECT   fileObj;
        PDEVICE_OBJECT devObj;
        NTSTATUS st = IoGetDeviceObjectPointer(
            &uDevName, FILE_READ_ATTRIBUTES, &fileObj, &devObj);
        if (!NT_SUCCESS(st)) continue;

        /* Get the physical device object (bottom of stack) */
        PDEVICE_OBJECT pdo = IoGetDeviceAttachmentBaseRef(devObj);
        if (!pdo) {
            ObDereferenceObject(fileObj);
            continue;
        }

        /* Create filter device */
        PDEVICE_OBJECT filterDev;
        st = IoCreateDevice(
            g_Kass.ControlDevice->DriverObject,
            sizeof(KASS_FILTER_EXTENSION),
            NULL,
            pdo->DeviceType,
            pdo->Characteristics & ~FILE_DEVICE_SECURE_OPEN,
            FALSE,
            &filterDev);

        ObDereferenceObject(pdo);

        if (!NT_SUCCESS(st)) {
            ObDereferenceObject(fileObj);
            continue;
        }

        PKASS_FILTER_EXTENSION ext =
            (PKASS_FILTER_EXTENSION)filterDev->DeviceExtension;
        ext->Type = KASS_FILTER_GPU;

        ext->LowerDevice = IoAttachDeviceToDeviceStack(filterDev, devObj);
        if (!ext->LowerDevice) {
            IoDeleteDevice(filterDev);
            ObDereferenceObject(fileObj);
            continue;
        }

        filterDev->Flags |= devObj->Flags &
            (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE);
        filterDev->Flags &= ~DO_DEVICE_INITIALIZING;

        g_Kass.GpuCtx->FilterDevices[g_Kass.GpuCtx->GpuCount++] = filterDev;
        ObDereferenceObject(fileObj);
    }

    if (g_Kass.GpuCtx->GpuCount == 0) {
        ExFreePoolWithTag(g_Kass.GpuCtx, KASS_TAG);
        g_Kass.GpuCtx = NULL;
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/*  Shutdown                                                           */
/* ------------------------------------------------------------------ */

void KassGpuShutdown(void)
{
    if (!g_Kass.GpuCtx) return;

    for (ULONG i = 0; i < g_Kass.GpuCtx->GpuCount; i++) {
        PDEVICE_OBJECT flt = g_Kass.GpuCtx->FilterDevices[i];
        PKASS_FILTER_EXTENSION ext =
            (PKASS_FILTER_EXTENSION)flt->DeviceExtension;
        IoDetachDevice(ext->LowerDevice);
        IoDeleteDevice(flt);
    }

    ExFreePoolWithTag(g_Kass.GpuCtx, KASS_TAG);
    g_Kass.GpuCtx = NULL;
}
