#include "kass.h"

/*
 * We define needed structures locally to avoid pulling in ntddstor.h/ntifs.h
 * dependency chains. Values match the Windows SDK/WDK definitions.
 */

#ifndef IOCTL_STORAGE_QUERY_PROPERTY
#define IOCTL_STORAGE_QUERY_PROPERTY  0x002D1400u
#endif

#ifndef FSCTL_GET_NTFS_VOLUME_DATA
#define FSCTL_GET_NTFS_VOLUME_DATA    0x00090064u
#endif

#ifndef IOCTL_ATA_PASS_THROUGH
#define IOCTL_ATA_PASS_THROUGH        0x0004D02Cu
#endif

#ifndef SMART_RCV_DRIVE_DATA
#define SMART_RCV_DRIVE_DATA          0x0007C088u
#endif

#ifndef IOCTL_SCSI_MINIPORT
#define IOCTL_SCSI_MINIPORT           0x0004D008u
#endif

#ifndef IOCTL_SCSI_PASS_THROUGH
#define IOCTL_SCSI_PASS_THROUGH       0x0004D004u
#endif

#ifndef IOCTL_SCSI_PASS_THROUGH_DIRECT
#define IOCTL_SCSI_PASS_THROUGH_DIRECT 0x0004D014u
#endif

#ifndef IOCTL_DISK_GET_DRIVE_GEOMETRY_EX
#define IOCTL_DISK_GET_DRIVE_GEOMETRY_EX 0x000700A0u
#endif

#pragma pack(push, 1)

typedef struct _STORAGE_DEVICE_DESCRIPTOR_K {
    ULONG  Version;
    ULONG  Size;
    UCHAR  DeviceType;
    UCHAR  DeviceTypeModifier;
    UCHAR  RemovableMedia;
    UCHAR  CommandQueueing;
    ULONG  VendorIdOffset;
    ULONG  ProductIdOffset;
    ULONG  ProductRevisionOffset;
    ULONG  SerialNumberOffset;
    ULONG  BusType;
    ULONG  RawPropertiesLength;
    UCHAR  RawDeviceProperties[1];
} STORAGE_DEVICE_DESCRIPTOR_K;

typedef struct _NTFS_VOLUME_DATA_K {
    LARGE_INTEGER VolumeSerialNumber;
    LARGE_INTEGER NumberSectors;
    LARGE_INTEGER TotalClusters;
    LARGE_INTEGER FreeClusters;
    LARGE_INTEGER TotalReserved;
    ULONG BytesPerSector;
    ULONG BytesPerCluster;
    ULONG BytesPerFileRecordSegment;
    ULONG ClustersPerFileRecordSegment;
    LARGE_INTEGER MftValidDataLength;
    LARGE_INTEGER MftStartLcn;
    LARGE_INTEGER Mft2StartLcn;
    LARGE_INTEGER MftZoneStart;
    LARGE_INTEGER MftZoneEnd;
} NTFS_VOLUME_DATA_K;

typedef struct _ATA_PASS_THROUGH_EX_K {
    USHORT    Length;
    USHORT    AtaFlags;
    UCHAR     PathId;
    UCHAR     TargetId;
    UCHAR     Lun;
    UCHAR     ReservedAsUchar;
    ULONG     DataTransferLength;
    ULONG     TimeOutValue;
    ULONG     ReservedAsUlong;
    ULONG_PTR DataBufferOffset;
    UCHAR     PreviousTaskFile[8];
    UCHAR     CurrentTaskFile[8];
} ATA_PASS_THROUGH_EX_K;

#pragma pack(pop)

/* ------------------------------------------------------------------ */
/*  Completion-routine patchers                                        */
/* ------------------------------------------------------------------ */

static void PatchStorageDescriptor(PIRP Irp)
{
    STORAGE_DEVICE_DESCRIPTOR_K* desc =
        (STORAGE_DEVICE_DESCRIPTOR_K*)Irp->AssociatedIrp.SystemBuffer;
    if (!desc) return;

    ULONG info = (ULONG)Irp->IoStatus.Information;
    if (info < sizeof(STORAGE_DEVICE_DESCRIPTOR_K)) return;
    if (desc->SerialNumberOffset == 0) return;
    if (desc->SerialNumberOffset >= info) return;

    PCHAR serial   = (PCHAR)desc + desc->SerialNumberOffset;
    ULONG space    = info - desc->SerialNumberOffset;

    RtlStringCbCopyA(serial, space, g_Kass.Spoofed.DiskSerial);
    InterlockedIncrement(&g_Kass.InterceptCount);
}

static void PatchNtfsVolume(PIRP Irp)
{
    if ((ULONG)Irp->IoStatus.Information < sizeof(NTFS_VOLUME_DATA_K)) return;

    NTFS_VOLUME_DATA_K* vol =
        (NTFS_VOLUME_DATA_K*)Irp->AssociatedIrp.SystemBuffer;
    vol->VolumeSerialNumber.QuadPart = g_Kass.Spoofed.NtfsSerial;
    InterlockedIncrement(&g_Kass.InterceptCount);
}

static void PatchAtaSerial(PUCHAR identifyData)
{
    char padded[20];
    RtlZeroMemory(padded, sizeof(padded));
    for (ULONG i = 0; i < 20 && g_Kass.Spoofed.DiskSerial[i]; i++)
        padded[i] = g_Kass.Spoofed.DiskSerial[i];
    for (ULONG i = (ULONG)strlen(padded); i < 20; i++)
        padded[i] = ' ';

    /* Serial is at ATA words 10-19 (bytes 20-39), byte-swapped pairs */
    for (int i = 0; i < 20; i += 2) {
        identifyData[20 + i]     = padded[i + 1];
        identifyData[20 + i + 1] = padded[i];
    }

    /* Also patch firmware revision (words 23-26, bytes 46-53) for consistency */
    char fwPad[8];
    RtlZeroMemory(fwPad, sizeof(fwPad));
    fwPad[0] = 'K'; fwPad[1] = '1'; fwPad[2] = '.'; fwPad[3] = '0';
    for (int i = 4; i < 8; i++) fwPad[i] = ' ';
    for (int i = 0; i < 8; i += 2) {
        identifyData[46 + i]     = fwPad[i + 1];
        identifyData[46 + i + 1] = fwPad[i];
    }
}

static void PatchAtaIdentify(PIRP Irp)
{
    ATA_PASS_THROUGH_EX_K* ata =
        (ATA_PASS_THROUGH_EX_K*)Irp->AssociatedIrp.SystemBuffer;
    if (!ata) return;

    /* CurrentTaskFile[6] = command register; 0xEC = IDENTIFY DEVICE */
    if (ata->CurrentTaskFile[6] != 0xEC) return;

    PUCHAR data = (PUCHAR)ata + ata->DataBufferOffset;
    PatchAtaSerial(data);
    InterlockedIncrement(&g_Kass.InterceptCount);
}

/*
 * SMART_RCV_DRIVE_DATA — used by WMI Win32_DiskDrive and direct SMART queries.
 * The identify data buffer starts at offset 16 (SENDCMDINPARAMS header).
 * Command ID 0xEC = IDENTIFY, 0xA1 = IDENTIFY PACKET DEVICE.
 */
static void PatchSmartIdentify(PIRP Irp)
{
    PUCHAR buf = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    if (!buf) return;

    ULONG info = (ULONG)Irp->IoStatus.Information;
    /* SENDCMDOUTPARAMS header is 16 bytes, then 512-byte identify data */
    if (info < 16 + 512) return;

    /* Check if this was an IDENTIFY command (byte 0 of output = status) */
    PUCHAR identifyData = buf + 16;
    PatchAtaSerial(identifyData);
    InterlockedIncrement(&g_Kass.InterceptCount);
}

/*
 * SCSI INQUIRY / VPD page 0x80 (Serial Number).
 * Anti-cheats send SCSI passthrough to bypass storage class drivers.
 */
static void PatchScsiPassthrough(PIRP Irp)
{
    PUCHAR buf = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    if (!buf) return;

    ULONG info = (ULONG)Irp->IoStatus.Information;
    if (info < 44 + 4) return;

    /*
     * SCSI_PASS_THROUGH structure: Length(2) + ScsiStatus(1) + PathId(1) +
     * TargetId(1) + Lun(1) + CdbLength(1) + SenseInfoLength(1) +
     * DataIn(1) + pad(3) + DataTransferLength(4) + TimeOutValue(4) +
     * DataBufferOffset(4/8) + SenseInfoOffset(4) + Cdb[16]
     * DataBufferOffset points to response data.
     */
    ULONG dataOffset;
    RtlCopyMemory(&dataOffset, buf + 18, sizeof(ULONG));
    if (dataOffset == 0 || dataOffset >= info) return;

    PUCHAR data = buf + dataOffset;
    ULONG dataLen = info - dataOffset;

    /* Check for VPD page 0x80 (Unit Serial Number) */
    if (dataLen >= 4 && (data[1] & 0x7F) == 0x80) {
        ULONG pageLen = data[3];
        if (pageLen > 0 && 4 + pageLen <= dataLen) {
            ULONG copyLen = pageLen;
            ULONG serialLen = (ULONG)strlen(g_Kass.Spoofed.DiskSerial);
            if (serialLen < copyLen) {
                RtlCopyMemory(data + 4, g_Kass.Spoofed.DiskSerial, serialLen);
                for (ULONG i = serialLen; i < copyLen; i++)
                    data[4 + i] = ' ';
            } else {
                RtlCopyMemory(data + 4, g_Kass.Spoofed.DiskSerial, copyLen);
            }
            InterlockedIncrement(&g_Kass.InterceptCount);
        }
    }

    /* Standard INQUIRY data: Vendor (8 bytes @ offset 8), Product (16 @ 16) */
    if (dataLen >= 36 && data[0] == 0x00 && (data[1] & 0xE0) == 0) {
        /* Don't patch vendor/product — just serial via VPD 0x80 */
    }
}

/* ------------------------------------------------------------------ */
/*  Completion routine                                                 */
/* ------------------------------------------------------------------ */

static NTSTATUS StorageCompletion(
    PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    if (!NT_SUCCESS(Irp->IoStatus.Status))
        return STATUS_SUCCESS;

    ULONG ioctl = (ULONG)(ULONG_PTR)Context;

    switch (ioctl) {
    case IOCTL_STORAGE_QUERY_PROPERTY:   PatchStorageDescriptor(Irp); break;
    case FSCTL_GET_NTFS_VOLUME_DATA:     PatchNtfsVolume(Irp);       break;
    case IOCTL_ATA_PASS_THROUGH:         PatchAtaIdentify(Irp);      break;
    case SMART_RCV_DRIVE_DATA:           PatchSmartIdentify(Irp);    break;
    case IOCTL_SCSI_PASS_THROUGH:
    case IOCTL_SCSI_PASS_THROUGH_DIRECT: PatchScsiPassthrough(Irp);  break;
    }

    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/*  Filter dispatch for storage devices                                */
/* ------------------------------------------------------------------ */

NTSTATUS KassStorageIoctl(PDEVICE_OBJECT Dev, PIRP Irp)
{
    PIO_STACK_LOCATION stk  = IoGetCurrentIrpStackLocation(Irp);
    ULONG              ioctl = stk->Parameters.DeviceIoControl.IoControlCode;
    PKASS_FILTER_EXTENSION ext = (PKASS_FILTER_EXTENSION)Dev->DeviceExtension;

    if (ioctl == IOCTL_STORAGE_QUERY_PROPERTY   ||
        ioctl == FSCTL_GET_NTFS_VOLUME_DATA     ||
        ioctl == IOCTL_ATA_PASS_THROUGH         ||
        ioctl == SMART_RCV_DRIVE_DATA           ||
        ioctl == IOCTL_SCSI_PASS_THROUGH        ||
        ioctl == IOCTL_SCSI_PASS_THROUGH_DIRECT) {

        IoCopyCurrentIrpStackLocationToNext(Irp);
        IoSetCompletionRoutine(Irp, StorageCompletion,
                               (PVOID)(ULONG_PTR)ioctl,
                               TRUE, FALSE, FALSE);
        return IoCallDriver(ext->LowerDevice, Irp);
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

/* ------------------------------------------------------------------ */
/*  Init: attach to every physical disk device                         */
/* ------------------------------------------------------------------ */

static BOOLEAN TryAttachStorageDevice(const WCHAR* devPath)
{
    UNICODE_STRING uName;
    RtlInitUnicodeString(&uName, devPath);

    PFILE_OBJECT   fileObj;
    PDEVICE_OBJECT diskDev;
    NTSTATUS st = IoGetDeviceObjectPointer(
        &uName, FILE_READ_ATTRIBUTES, &fileObj, &diskDev);
    if (!NT_SUCCESS(st))
        return FALSE;

    if (g_Kass.StorageCtx->DiskCount >= KASS_MAX_DISKS) {
        ObDereferenceObject(fileObj);
        return FALSE;
    }

    PDEVICE_OBJECT filterDev;
    st = IoCreateDevice(
        g_Kass.ControlDevice->DriverObject,
        sizeof(KASS_FILTER_EXTENSION),
        NULL,
        diskDev->DeviceType,
        diskDev->Characteristics,
        FALSE,
        &filterDev);

    if (!NT_SUCCESS(st)) {
        ObDereferenceObject(fileObj);
        return FALSE;
    }

    PKASS_FILTER_EXTENSION ext =
        (PKASS_FILTER_EXTENSION)filterDev->DeviceExtension;
    ext->Type = KASS_FILTER_STORAGE;

    ext->LowerDevice = IoAttachDeviceToDeviceStack(filterDev, diskDev);
    if (!ext->LowerDevice) {
        IoDeleteDevice(filterDev);
        ObDereferenceObject(fileObj);
        return FALSE;
    }

    filterDev->Flags |= diskDev->Flags &
        (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE);
    filterDev->Flags &= ~DO_DEVICE_INITIALIZING;

    g_Kass.StorageCtx->FilterDevices[g_Kass.StorageCtx->DiskCount++] =
        filterDev;
    ObDereferenceObject(fileObj);
    return TRUE;
}

NTSTATUS KassStorageInit(void)
{
    g_Kass.StorageCtx = (KASS_STORAGE_CONTEXT*)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(KASS_STORAGE_CONTEXT), KASS_TAG);
    if (!g_Kass.StorageCtx)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(g_Kass.StorageCtx, sizeof(KASS_STORAGE_CONTEXT));

    WCHAR name[64];
    for (ULONG i = 0; i < KASS_MAX_DISKS; i++) {
        /* Try \Device\Harddisk0\DR0 (classic SCSI/SATA path) */
        RtlStringCbPrintfW(name, sizeof(name),
                            L"\\Device\\Harddisk%u\\DR%u", i, i);
        TryAttachStorageDevice(name);

        /* Try \Device\Harddisk0\Partition0 (partition manager PDO) */
        RtlStringCbPrintfW(name, sizeof(name),
                            L"\\Device\\Harddisk%u\\Partition0", i);
        TryAttachStorageDevice(name);
    }

    /* Try \Device\HarddiskVolumeN (volume devices, common on NVMe) */
    for (ULONG i = 1; i <= 8; i++) {
        RtlStringCbPrintfW(name, sizeof(name),
                            L"\\Device\\HarddiskVolume%u", i);
        TryAttachStorageDevice(name);
    }

    if (g_Kass.StorageCtx->DiskCount == 0) {
        ExFreePoolWithTag(g_Kass.StorageCtx, KASS_TAG);
        g_Kass.StorageCtx = NULL;
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/*  Shutdown: detach all filter devices                                */
/* ------------------------------------------------------------------ */

void KassStorageShutdown(void)
{
    if (!g_Kass.StorageCtx) return;

    for (ULONG i = 0; i < g_Kass.StorageCtx->DiskCount; i++) {
        PDEVICE_OBJECT flt = g_Kass.StorageCtx->FilterDevices[i];
        PKASS_FILTER_EXTENSION ext =
            (PKASS_FILTER_EXTENSION)flt->DeviceExtension;
        IoDetachDevice(ext->LowerDevice);
        IoDeleteDevice(flt);
    }

    ExFreePoolWithTag(g_Kass.StorageCtx, KASS_TAG);
    g_Kass.StorageCtx = NULL;
}
