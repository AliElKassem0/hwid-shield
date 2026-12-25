#include "kass.h"

/*
 * SMBIOS patcher — modifies the Windows-cached SMBIOS data in the registry.
 * GetSystemFirmwareTable reads from this cache, so patching it is effective
 * for all user-mode callers.
 *
 * Key: HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data
 * Value: SMBiosData (REG_BINARY)
 */

typedef struct _SMBIOS_HEADER {
    UCHAR  Type;
    UCHAR  Length;
    USHORT Handle;
} SMBIOS_HEADER;

/* Skip past the formatted area and strings to the next structure */
static PUCHAR NextStructure(PUCHAR cur, PUCHAR end)
{
    SMBIOS_HEADER* hdr = (SMBIOS_HEADER*)cur;
    cur += hdr->Length;

    /* Strings are null-terminated; list ends with double-null */
    while (cur < end - 1) {
        if (cur[0] == 0 && cur[1] == 0)
            return cur + 2;
        cur++;
    }
    return end;
}

/* Find the Nth (1-based) string in the structure's string area.
 * Returns pointer to string start and its length in *outLen. */
static PCHAR FindString(PUCHAR structStart, UCHAR stringIndex, PUCHAR end, ULONG* outLen)
{
    if (stringIndex == 0) return NULL;

    SMBIOS_HEADER* hdr = (SMBIOS_HEADER*)structStart;
    PCHAR str = (PCHAR)(structStart + hdr->Length);
    UCHAR idx = 1;

    while ((PUCHAR)str < end && *str != '\0') {
        if (idx == stringIndex) {
            *outLen = (ULONG)strlen(str);
            return str;
        }
        str += strlen(str) + 1;
        idx++;
    }
    return NULL;
}

/* Overwrite a string in-place (truncate/pad to original length) */
static void PatchStringInPlace(PCHAR dest, ULONG destLen, const char* src)
{
    ULONG srcLen = (ULONG)strlen(src);
    ULONG copyLen = (srcLen < destLen) ? srcLen : destLen;
    RtlCopyMemory(dest, src, copyLen);
    for (ULONG i = copyLen; i < destLen; i++)
        dest[i] = ' ';
}

/* ------------------------------------------------------------------ */
/*  Registry read/write helpers                                        */
/* ------------------------------------------------------------------ */

static NTSTATUS ReadSmbiosRegistry(PVOID* outData, ULONG* outSize)
{
    UNICODE_STRING path;
    RtlInitUnicodeString(&path,
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data");

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hKey;
    NTSTATUS st = ZwOpenKey(&hKey, KEY_READ, &oa);
    if (!NT_SUCCESS(st)) return st;

    UNICODE_STRING valName;
    RtlInitUnicodeString(&valName, L"SMBiosData");

    ULONG resultLen = 0;
    st = ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation, NULL, 0, &resultLen);
    if (st != STATUS_BUFFER_TOO_SMALL && st != STATUS_BUFFER_OVERFLOW) {
        ZwClose(hKey);
        return st;
    }

    PKEY_VALUE_PARTIAL_INFORMATION info =
        (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePoolWithTag(
            PagedPool, resultLen, KASS_TAG);
    if (!info) {
        ZwClose(hKey);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    st = ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation,
                         info, resultLen, &resultLen);
    ZwClose(hKey);

    if (!NT_SUCCESS(st)) {
        ExFreePoolWithTag(info, KASS_TAG);
        return st;
    }

    *outSize = info->DataLength;
    *outData = ExAllocatePoolWithTag(PagedPool, info->DataLength, KASS_TAG);
    if (!*outData) {
        ExFreePoolWithTag(info, KASS_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(*outData, info->Data, info->DataLength);
    ExFreePoolWithTag(info, KASS_TAG);
    return STATUS_SUCCESS;
}

static NTSTATUS WriteSmbiosRegistry(PVOID data, ULONG size)
{
    UNICODE_STRING path;
    RtlInitUnicodeString(&path,
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data");

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hKey;
    NTSTATUS st = ZwOpenKey(&hKey, KEY_SET_VALUE, &oa);
    if (!NT_SUCCESS(st)) return st;

    UNICODE_STRING valName;
    RtlInitUnicodeString(&valName, L"SMBiosData");

    st = ZwSetValueKey(hKey, &valName, 0, REG_BINARY, data, size);
    ZwClose(hKey);
    return st;
}

/* ------------------------------------------------------------------ */
/*  Init / Shutdown                                                    */
/* ------------------------------------------------------------------ */

NTSTATUS KassSmbiosInit(void)
{
    PVOID data = NULL;
    ULONG size = 0;

    NTSTATUS st = ReadSmbiosRegistry(&data, &size);
    if (!NT_SUCCESS(st))
        return st;

    /* Save original for restoration */
    g_Kass.Original.SmbiosData = ExAllocatePoolWithTag(PagedPool, size, KASS_TAG);
    if (g_Kass.Original.SmbiosData) {
        RtlCopyMemory(g_Kass.Original.SmbiosData, data, size);
        g_Kass.Original.SmbiosSize = size;
    }

    /*
     * The registry value starts with an 8-byte header:
     *   BYTE  Used20CallingMethod
     *   BYTE  SMBIOSMajorVersion
     *   BYTE  SMBIOSMinorVersion
     *   BYTE  DmiRevision
     *   DWORD Length
     * Followed by the raw SMBIOS table data.
     */
    ULONG hdrSize = 8;
    if (size <= hdrSize) {
        ExFreePoolWithTag(data, KASS_TAG);
        return STATUS_DATA_ERROR;
    }

    PUCHAR tableStart = (PUCHAR)data + hdrSize;
    PUCHAR tableEnd   = (PUCHAR)data + size;
    PUCHAR cur = tableStart;

    while (cur < tableEnd - 4) {
        SMBIOS_HEADER* hdr = (SMBIOS_HEADER*)cur;

        if (hdr->Type == 1 && hdr->Length >= 0x19) {
            /* Type 1 — System Information: UUID at offset 0x08 (16 bytes) */
            RtlCopyMemory(cur + 0x08, g_Kass.Spoofed.BiosUuid, 16);
        }

        if (hdr->Type == 17 && hdr->Length >= 0x1B) {
            /* Type 17 — Memory Device: serial number string index at 0x18 */
            UCHAR serialIdx = cur[0x18];
            if (serialIdx > 0) {
                ULONG slen = 0;
                PUCHAR nextStruct = NextStructure(cur, tableEnd);
                PCHAR str = FindString(cur, serialIdx, nextStruct, &slen);
                if (str && slen > 0) {
                    static ULONG s_dimmIdx = 0;
                    ULONG di = s_dimmIdx++;
                    if (di < KASS_MAX_DIMMS)
                        PatchStringInPlace(str, slen, g_Kass.Spoofed.RamSerial[di]);
                }
            }
        }

        if (hdr->Type == 127) /* End-of-table */
            break;

        cur = NextStructure(cur, tableEnd);
    }

    /* Write patched data back to registry */
    st = WriteSmbiosRegistry(data, size);
    ExFreePoolWithTag(data, KASS_TAG);

    if (NT_SUCCESS(st))
        g_Kass.Original.SmbiosPatched = TRUE;

    return st;
}

void KassSmbiosShutdown(void)
{
    if (g_Kass.Original.SmbiosPatched && g_Kass.Original.SmbiosData) {
        WriteSmbiosRegistry(g_Kass.Original.SmbiosData,
                            g_Kass.Original.SmbiosSize);
        g_Kass.Original.SmbiosPatched = FALSE;
    }

    if (g_Kass.Original.SmbiosData) {
        ExFreePoolWithTag(g_Kass.Original.SmbiosData, KASS_TAG);
        g_Kass.Original.SmbiosData = NULL;
        g_Kass.Original.SmbiosSize = 0;
    }
}
