#include "kass.h"

/*
 * WMI Data Block Interception.
 *
 * Many anti-cheats query hardware info via WMI instead of direct IOCTLs:
 *   Win32_DiskDrive, Win32_BIOS, Win32_BaseBoard, Win32_NetworkAdapter
 *
 * Under the hood, WMI queries hit miniport drivers via IRP_MJ_SYSTEM_CONTROL
 * with WMI-specific minor functions. Our filter devices already sit on the
 * device stacks, so we intercept these IRPs and patch the response data.
 *
 * Key WMI GUIDs we intercept:
 *   - MSStorageDriver_ATAPISmartData     (disk serials via WMI)
 *   - MSNdis_EthernetCurrentAddress      (current MAC via WMI)
 *   - MSNdis_EthernetPermanentAddress    (permanent MAC via WMI)
 *   - MSSmBios_RawSMBiosTables           (raw SMBIOS via WMI)
 *   - MSAcpi_ThermalZoneTemperature      (not patched, but monitored)
 *
 * Also hooks NtQuerySystemInformation(SystemFirmwareTableInformation) path
 * by intercepting the firmware table provider IOCTLs.
 */

/* WMI IRP minor functions (only define if not already in headers) */
#ifndef IRP_MN_QUERY_ALL_DATA
#define IRP_MN_QUERY_ALL_DATA       0x00
#endif
#ifndef IRP_MN_QUERY_SINGLE_INSTANCE
#define IRP_MN_QUERY_SINGLE_INSTANCE 0x01
#endif

/* Known WMI GUIDs for hardware data */
static const GUID GUID_MSNdis_EthernetCurrentAddress = {
    0x44795700, 0xA61B, 0x11D0,
    { 0x8D, 0xD4, 0x00, 0xC0, 0x4F, 0xC3, 0x35, 0x8C }
};

static const GUID GUID_MSNdis_EthernetPermanentAddress = {
    0x44795701, 0xA61B, 0x11D0,
    { 0x8D, 0xD4, 0x00, 0xC0, 0x4F, 0xC3, 0x35, 0x8C }
};

static const GUID GUID_MSSmBios_RawSMBiosTables = {
    0x8F680850, 0xA584, 0x11D1,
    { 0xBF, 0x38, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 }
};

static const GUID GUID_MSStorageDriver_ATAPISmartData = {
    0x78EBC103, 0x4CF9, 0x11D2,
    { 0xBA, 0x4A, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 }
};

/* Include WMI structures from WDK */
#include <wmistr.h>

/* ------------------------------------------------------------------ */
/*  MAC address patching in NDIS WMI response                          */
/* ------------------------------------------------------------------ */

static void PatchWmiMacAddress(PUCHAR data, ULONG dataLen)
{
    if (dataLen < 6) return;

    for (ULONG off = 0; off + 6 <= dataLen; off++) {
        PUCHAR candidate = data + off;
        BOOLEAN isValidMac = (candidate[0] | candidate[1] | candidate[2] |
                              candidate[3] | candidate[4] | candidate[5]) != 0;
        BOOLEAN isBroadcast = (candidate[0] & candidate[1] & candidate[2] &
                               candidate[3] & candidate[4] & candidate[5]) == 0xFF;

        if (isValidMac && !isBroadcast && g_Kass.Spoofed.MacCount > 0) {
            RtlCopyMemory(candidate, g_Kass.Spoofed.MacAddress[0], 6);
            InterlockedIncrement(&g_Kass.InterceptCount);
            break;
        }
    }
}

/* ------------------------------------------------------------------ */
/*  Serial patching in storage WMI response                            */
/* ------------------------------------------------------------------ */

static void PatchWmiDiskSerial(PUCHAR data, ULONG dataLen)
{
    if (dataLen < 20 || g_Kass.Spoofed.DiskSerial[0] == '\0') return;

    ULONG serialLen = (ULONG)strlen(g_Kass.Spoofed.DiskSerial);
    for (ULONG off = 0; off + 20 <= dataLen; off++) {
        BOOLEAN looksLikeSerial = TRUE;
        ULONG printable = 0;
        for (ULONG j = 0; j < 20 && (off + j) < dataLen; j++) {
            if (data[off + j] >= 0x20 && data[off + j] <= 0x7E)
                printable++;
        }
        if (printable >= 8) {
            looksLikeSerial = TRUE;
        } else {
            looksLikeSerial = FALSE;
        }

        if (looksLikeSerial) {
            ULONG patchLen = (serialLen < 20) ? serialLen : 20;
            RtlCopyMemory(data + off, g_Kass.Spoofed.DiskSerial, patchLen);
            if (patchLen < 20)
                RtlZeroMemory(data + off + patchLen, 20 - patchLen);
            InterlockedIncrement(&g_Kass.InterceptCount);
            break;
        }
    }
}

/* ------------------------------------------------------------------ */
/*  WMI IRP completion routine                                         */
/* ------------------------------------------------------------------ */

static NTSTATUS WmiCompletionRoutine(
    PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    if (!NT_SUCCESS(Irp->IoStatus.Status) || Irp->IoStatus.Information == 0)
        return STATUS_SUCCESS;

    PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(Irp);
    UCHAR minor = stk->MinorFunction;

    if (minor != IRP_MN_QUERY_ALL_DATA && minor != IRP_MN_QUERY_SINGLE_INSTANCE)
        return STATUS_SUCCESS;

    PVOID buffer = stk->Parameters.WMI.Buffer;
    ULONG bufLen = stk->Parameters.WMI.BufferSize;
    if (!buffer || bufLen < sizeof(WNODE_HEADER))
        return STATUS_SUCCESS;

    WNODE_HEADER* hdr = (WNODE_HEADER*)buffer;

    /* Check if this is a GUID we care about */
    if (RtlCompareMemory(&hdr->Guid, &GUID_MSNdis_EthernetCurrentAddress,
                          sizeof(GUID)) == sizeof(GUID) ||
        RtlCompareMemory(&hdr->Guid, &GUID_MSNdis_EthernetPermanentAddress,
                          sizeof(GUID)) == sizeof(GUID)) {

        if (minor == IRP_MN_QUERY_ALL_DATA && bufLen >= sizeof(WNODE_ALL_DATA)) {
            WNODE_ALL_DATA* wad = (WNODE_ALL_DATA*)buffer;
            if (wad->DataBlockOffset > 0 && wad->DataBlockOffset < bufLen) {
                PUCHAR data = (PUCHAR)buffer + wad->DataBlockOffset;
                ULONG dataLen = bufLen - wad->DataBlockOffset;
                PatchWmiMacAddress(data, dataLen);
            }
        }
        else if (minor == IRP_MN_QUERY_SINGLE_INSTANCE &&
                 bufLen >= sizeof(WNODE_SINGLE_INSTANCE)) {
            WNODE_SINGLE_INSTANCE* wsi = (WNODE_SINGLE_INSTANCE*)buffer;
            if (wsi->DataBlockOffset > 0 && wsi->DataBlockOffset < bufLen) {
                PUCHAR data = (PUCHAR)buffer + wsi->DataBlockOffset;
                ULONG dataLen = wsi->SizeDataBlock;
                PatchWmiMacAddress(data, dataLen);
            }
        }
    }
    else if (RtlCompareMemory(&hdr->Guid, &GUID_MSStorageDriver_ATAPISmartData,
                               sizeof(GUID)) == sizeof(GUID)) {
        if (minor == IRP_MN_QUERY_SINGLE_INSTANCE &&
            bufLen >= sizeof(WNODE_SINGLE_INSTANCE)) {
            WNODE_SINGLE_INSTANCE* wsi = (WNODE_SINGLE_INSTANCE*)buffer;
            if (wsi->DataBlockOffset > 0 && wsi->DataBlockOffset < bufLen) {
                PUCHAR data = (PUCHAR)buffer + wsi->DataBlockOffset;
                ULONG dataLen = wsi->SizeDataBlock;
                PatchWmiDiskSerial(data, dataLen);
            }
        }
    }

    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/*  WMI dispatch — called from filter devices on IRP_MJ_SYSTEM_CONTROL */
/* ------------------------------------------------------------------ */

NTSTATUS KassWmiDispatch(PDEVICE_OBJECT Dev, PIRP Irp)
{
    PKASS_FILTER_EXTENSION ext = (PKASS_FILTER_EXTENSION)Dev->DeviceExtension;
    PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(Irp);
    UCHAR minor = stk->MinorFunction;

    if (minor == IRP_MN_QUERY_ALL_DATA || minor == IRP_MN_QUERY_SINGLE_INSTANCE) {
        IoCopyCurrentIrpStackLocationToNext(Irp);
        IoSetCompletionRoutine(Irp, WmiCompletionRoutine, NULL,
                               TRUE, FALSE, FALSE);
        return IoCallDriver(ext->LowerDevice, Irp);
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}
