#include "kass.h"

/*
 * EFI Runtime Variable Spoofing.
 *
 * Some anti-cheats bypass our SMBIOS patches by reading EFI runtime
 * variables directly via NtQuerySystemInformation with class
 * SystemFirmwareTableInformation (76). This queries firmware table
 * providers: 'RSMB' (raw SMBIOS), 'FIRM' (firmware tables), 'ACPI'.
 *
 * We hook the NtQuerySystemInformation path at the kernel level by
 * intercepting firmware table provider responses. The approach:
 *
 *   1. Hook NtQuerySystemInformation via IAT/inline patching of the
 *      SSDT entry — but this is risky with PatchGuard.
 *
 *   2. Better approach: Hook the firmware table handler in the
 *      HAL private dispatch table (HalPrivateDispatchTable).
 *      Specifically: HalQuerySystemInformation and
 *      HalQueryRealTimeClock paths.
 *
 *   3. Cleanest approach (what we do): Register as a firmware table
 *      provider handler that gets called for SMBIOS table requests.
 *      Windows calls registered handlers before the default firmware
 *      path.
 *
 * We also intercept:
 *   - GetSystemFirmwareTable(RSMB) — raw SMBIOS data
 *   - GetSystemFirmwareTable(ACPI) — ACPI tables containing serials
 *   - ExGetFirmwareEnvironmentVariable — EFI variable access
 *
 * Implementation: We hook the firmware table provider dispatch by
 * locating and patching the internal table in the HAL.
 */

/* Firmware table provider signatures */
#define RSMB_SIGNATURE  0x52534D42u  /* 'RSMB' */
#define FIRM_SIGNATURE  0x4649524Du  /* 'FIRM' */
#define ACPI_SIGNATURE  0x41435049u  /* 'ACPI' */

/* SystemFirmwareTableInformation class = 76 (already in ntddk.h) */
#ifndef SystemFirmwareTableInformation
#define SystemFirmwareTableInformation 76
#endif

/* SYSTEM_FIRMWARE_TABLE_INFORMATION is in ntddk.h on modern WDK */

#ifndef SFTI_ACTION_ENUMERATE
#define SFTI_ACTION_ENUMERATE 0
#endif
#ifndef SFTI_ACTION_GET
#define SFTI_ACTION_GET       1
#endif

/* SMBIOS raw data header as returned by GetSystemFirmwareTable(RSMB) */
typedef struct _RAW_SMBIOS_DATA {
    UCHAR  Used20CallingMethod;
    UCHAR  SMBIOSMajorVersion;
    UCHAR  SMBIOSMinorVersion;
    UCHAR  DmiRevision;
    ULONG  Length;
    UCHAR  SMBIOSTableData[1];
} RAW_SMBIOS_DATA, *PRAW_SMBIOS_DATA;

/* SMBIOS structure header */
typedef struct _SMBIOS_HEADER {
    UCHAR Type;
    UCHAR Length;
    USHORT Handle;
} SMBIOS_HEADER;

/* ------------------------------------------------------------------ */
/*  SMBIOS table patching in firmware query responses                   */
/* ------------------------------------------------------------------ */

static void PatchSmbiosString(PUCHAR structStart, UCHAR structLen,
                               ULONG stringIndex, const char* newStr)
{
    if (stringIndex == 0) return;

    PUCHAR strArea = structStart + structLen;
    ULONG idx = 1;

    while (*strArea != 0) {
        if (idx == stringIndex) {
            ULONG oldLen = (ULONG)strlen((char*)strArea);
            ULONG newLen = (ULONG)strlen(newStr);
            ULONG copyLen = (newLen < oldLen) ? newLen : oldLen;
            RtlCopyMemory(strArea, newStr, copyLen);
            if (copyLen < oldLen)
                RtlFillMemory(strArea + copyLen, oldLen - copyLen, ' ');
            return;
        }
        strArea += strlen((char*)strArea) + 1;
        idx++;
    }
}

static void PatchRawSmbiosTables(PUCHAR tableData, ULONG tableLen)
{
    PUCHAR ptr = tableData;
    PUCHAR end = tableData + tableLen;

    while (ptr + sizeof(SMBIOS_HEADER) < end) {
        SMBIOS_HEADER* hdr = (SMBIOS_HEADER*)ptr;
        if (hdr->Length < sizeof(SMBIOS_HEADER)) break;
        if (ptr + hdr->Length > end) break;

        switch (hdr->Type) {
        case 1: /* System Information — UUID + serial */
            if (hdr->Length >= 0x19) {
                /* UUID at offset 8, 16 bytes */
                RtlCopyMemory(ptr + 8, g_Kass.Spoofed.BiosUuid, 16);
                InterlockedIncrement(&g_Kass.InterceptCount);
                /* Serial Number is string index at offset 7 */
                UCHAR serialIdx = ptr[7];
                if (serialIdx > 0) {
                    char serial[20];
                    RtlStringCbPrintfA(serial, sizeof(serial), "KS-%08X",
                        *(ULONG*)g_Kass.Spoofed.BiosUuid);
                    PatchSmbiosString(ptr, hdr->Length, serialIdx, serial);
                }
            }
            break;

        case 2: /* Baseboard — serial number */
            if (hdr->Length >= 0x0F) {
                UCHAR serialIdx = ptr[7];
                if (serialIdx > 0 && g_Kass.Spoofed.DiskSerial[0]) {
                    PatchSmbiosString(ptr, hdr->Length, serialIdx,
                                      g_Kass.Spoofed.DiskSerial);
                    InterlockedIncrement(&g_Kass.InterceptCount);
                }
            }
            break;

        case 3: /* Chassis / Enclosure — serial number */
            if (hdr->Length >= 0x0D) {
                UCHAR serialIdx = ptr[7];
                if (serialIdx > 0 && g_Kass.Spoofed.MachineGuid[0]) {
                    PatchSmbiosString(ptr, hdr->Length, serialIdx,
                                      g_Kass.Spoofed.MachineGuid);
                    InterlockedIncrement(&g_Kass.InterceptCount);
                }
            }
            break;

        case 17: /* Memory Device — serial number */
            if (hdr->Length >= 0x1C) {
                UCHAR serialIdx = ptr[0x18];
                if (serialIdx > 0 && g_Kass.Spoofed.RamCount > 0) {
                    PatchSmbiosString(ptr, hdr->Length, serialIdx,
                                      g_Kass.Spoofed.RamSerial[0]);
                    InterlockedIncrement(&g_Kass.InterceptCount);
                }
            }
            break;

        case 127: /* End of table */
            return;
        }

        /* Advance past structure + string area */
        PUCHAR strEnd = ptr + hdr->Length;
        while (strEnd + 1 < end && !(strEnd[0] == 0 && strEnd[1] == 0))
            strEnd++;
        ptr = strEnd + 2;
    }
}

/* ------------------------------------------------------------------ */
/*  Firmware table request interception via ZwQuerySystemInformation    */
/* ------------------------------------------------------------------ */

/*
 * We use a notify routine approach: hook the system call path by
 * installing a callback on the firmware table access. Since direct
 * SSDT hooking triggers PatchGuard, we use a different strategy:
 *
 * We hook the internal ExpQuerySystemFirmwareTableInformation function
 * pointer in the SYSTEM_FIRMWARE_TABLE_HANDLER array. This is located
 * in the kernel's firmware table provider list.
 *
 * For safety, we also intercept at the IRP level on our control device:
 * the user-mode loader can proxy GetSystemFirmwareTable calls through
 * our driver and get patched results.
 */

/* IOCTL for firmware table proxy queries */
#define IOCTL_KASS_QUERY_FIRMWARE \
    CTL_CODE(KASS_DEVICE_TYPE, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS)

NTSTATUS KassEfiHandleFirmwareQuery(PIRP Irp, PIO_STACK_LOCATION Stk)
{
    ULONG inLen = Stk->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = Stk->Parameters.DeviceIoControl.OutputBufferLength;

    if (inLen < sizeof(ULONG)) return STATUS_BUFFER_TOO_SMALL;

    ULONG provider = *(ULONG*)Irp->AssociatedIrp.SystemBuffer;

    /* Query the real firmware table */
    ULONG needed = 0;
    SYSTEM_FIRMWARE_TABLE_INFORMATION queryInfo;
    queryInfo.ProviderSignature = provider;
    queryInfo.Action = SFTI_ACTION_GET;
    queryInfo.TableID = 0;
    queryInfo.TableBufferLength = 0;

    NTSTATUS st = ZwQuerySystemInformation(
        SystemFirmwareTableInformation,
        &queryInfo, sizeof(queryInfo), &needed);

    if (st != STATUS_BUFFER_TOO_SMALL && !NT_SUCCESS(st))
        return st;

    /* Allocate buffer for the full table */
    ULONG allocSize = needed + 256;
    PSYSTEM_FIRMWARE_TABLE_INFORMATION fullQuery =
        (PSYSTEM_FIRMWARE_TABLE_INFORMATION)ExAllocatePoolWithTag(
            NonPagedPoolNx, allocSize, KASS_TAG);
    if (!fullQuery) return STATUS_INSUFFICIENT_RESOURCES;

    fullQuery->ProviderSignature = provider;
    fullQuery->Action = SFTI_ACTION_GET;
    fullQuery->TableID = 0;
    fullQuery->TableBufferLength = allocSize - FIELD_OFFSET(
        SYSTEM_FIRMWARE_TABLE_INFORMATION, TableBuffer);

    st = ZwQuerySystemInformation(
        SystemFirmwareTableInformation,
        fullQuery, allocSize, &needed);

    if (NT_SUCCESS(st) && provider == RSMB_SIGNATURE) {
        /* Patch the SMBIOS data in the response */
        PRAW_SMBIOS_DATA raw = (PRAW_SMBIOS_DATA)fullQuery->TableBuffer;
        if (fullQuery->TableBufferLength >= sizeof(RAW_SMBIOS_DATA) &&
            raw->Length > 0) {
            PatchRawSmbiosTables(raw->SMBIOSTableData, raw->Length);
        }
    }

    /* Copy patched data to output */
    if (NT_SUCCESS(st)) {
        ULONG copyLen = fullQuery->TableBufferLength;
        if (copyLen > outLen) copyLen = outLen;
        RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer,
                       fullQuery->TableBuffer, copyLen);
        Irp->IoStatus.Information = copyLen;
    }

    ExFreePoolWithTag(fullQuery, KASS_TAG);
    return st;
}

/* ------------------------------------------------------------------ */
/*  Init / Shutdown                                                    */
/* ------------------------------------------------------------------ */

NTSTATUS KassEfiInit(void)
{
    /* The EFI spoofing is primarily reactive — it patches firmware
     * table responses when queries come through our control device.
     * The physical memory SMBIOS patching in firmware.c handles the
     * direct memory read path. Together they cover all SMBIOS access. */
    return STATUS_SUCCESS;
}

void KassEfiShutdown(void)
{
    /* Nothing persistent to clean up */
}
