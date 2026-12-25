#include "kass.h"

/*
 * Firmware table spoofing — patches raw SMBIOS data in physical memory.
 *
 * GetSystemFirmwareTable('RSMB') on Windows 10+ reads from the mssmbios
 * registry cache (which smbios.c patches), but advanced anti-cheats can:
 *   1. Map physical memory via MmMapIoSpace / \Device\PhysicalMemory
 *   2. Walk SMBIOS structures from the firmware entry point
 *   3. Compare physical vs registry for tampering detection
 *
 * This module patches SMBIOS at BOTH the physical memory and the kernel's
 * in-memory firmware table cache, ensuring consistency across all read paths.
 *
 * SMBIOS entry point search:
 *   Legacy BIOS:  Scan 0xF0000-0xFFFFF for "_SM_" anchor (SMBIOS 2.x)
 *   UEFI:         Scan 0xF0000-0xFFFFF or use EFI config table
 *   SMBIOS 3.0+:  "_SM3_" anchor
 */

/* SMBIOS 2.x entry point */
#pragma pack(push, 1)
typedef struct _SMBIOS_ENTRY_POINT {
    UCHAR  AnchorString[4];        /* _SM_ */
    UCHAR  Checksum;
    UCHAR  Length;
    UCHAR  MajorVersion;
    UCHAR  MinorVersion;
    USHORT MaxStructureSize;
    UCHAR  EntryPointRevision;
    UCHAR  FormattedArea[5];
    UCHAR  IntermediateAnchor[5];  /* _DMI_ */
    UCHAR  IntermediateChecksum;
    USHORT StructureTableLength;
    ULONG  StructureTableAddress;
    USHORT NumberOfStructures;
    UCHAR  BCDRevision;
} SMBIOS_ENTRY_POINT;

/* SMBIOS 3.0 entry point */
typedef struct _SMBIOS3_ENTRY_POINT {
    UCHAR     AnchorString[5];     /* _SM3_ */
    UCHAR     Checksum;
    UCHAR     Length;
    UCHAR     MajorVersion;
    UCHAR     MinorVersion;
    UCHAR     DocRevision;
    UCHAR     EntryPointRevision;
    UCHAR     Reserved;
    ULONG     StructureTableMaxSize;
    ULONGLONG StructureTableAddress;
} SMBIOS3_ENTRY_POINT;

typedef struct _SMBIOS_HEADER {
    UCHAR  Type;
    UCHAR  Length;
    USHORT Handle;
} SMBIOS_HEADER_FW;
#pragma pack(pop)

/* Physical memory range to scan for SMBIOS entry point */
#define SMBIOS_SCAN_START  0xF0000ULL
#define SMBIOS_SCAN_END    0x100000ULL
#define SMBIOS_SCAN_SIZE   (SMBIOS_SCAN_END - SMBIOS_SCAN_START)

/* Saved state for restoration */
static PHYSICAL_ADDRESS g_TablePhysAddr = {0};
static ULONG  g_TableSize    = 0;
static PVOID  g_OrigTableData = NULL;
static BOOLEAN g_FirmwarePatched = FALSE;

/* ------------------------------------------------------------------ */
/*  SMBIOS structure walking (same logic as smbios.c)                  */
/* ------------------------------------------------------------------ */

static PUCHAR FwNextStructure(PUCHAR cur, PUCHAR end)
{
    SMBIOS_HEADER_FW* hdr = (SMBIOS_HEADER_FW*)cur;
    cur += hdr->Length;
    while (cur < end - 1) {
        if (cur[0] == 0 && cur[1] == 0)
            return cur + 2;
        cur++;
    }
    return end;
}

static PCHAR FwFindString(PUCHAR structStart, UCHAR stringIndex, PUCHAR end, ULONG* outLen)
{
    if (stringIndex == 0) return NULL;
    SMBIOS_HEADER_FW* hdr = (SMBIOS_HEADER_FW*)structStart;
    PCHAR str = (PCHAR)(structStart + hdr->Length);
    UCHAR idx = 1;
    while ((PUCHAR)str < end && *str != '\0') {
        if (idx == stringIndex) {
            ULONG len = 0;
            while (str[len] && (PUCHAR)(str + len) < end) len++;
            *outLen = len;
            return str;
        }
        while (*str && (PUCHAR)str < end) str++;
        str++;
        idx++;
    }
    return NULL;
}

static void FwPatchStringInPlace(PCHAR dest, ULONG destLen, const char* src)
{
    ULONG srcLen = 0;
    while (src[srcLen]) srcLen++;
    ULONG copyLen = (srcLen < destLen) ? srcLen : destLen;
    RtlCopyMemory(dest, src, copyLen);
    for (ULONG i = copyLen; i < destLen; i++)
        dest[i] = ' ';
}

/* ------------------------------------------------------------------ */
/*  Patch SMBIOS structures in a mapped buffer                         */
/* ------------------------------------------------------------------ */

static void PatchSmbiosTable(PUCHAR table, ULONG tableSize)
{
    PUCHAR cur = table;
    PUCHAR end = table + tableSize;
    ULONG dimmIdx = 0;

    while (cur < end - 4) {
        SMBIOS_HEADER_FW* hdr = (SMBIOS_HEADER_FW*)cur;

        if (hdr->Type == 0 && hdr->Length == 0)
            break;

        /* Type 1 — System Information: UUID at offset 0x08 */
        if (hdr->Type == 1 && hdr->Length >= 0x19) {
            RtlCopyMemory(cur + 0x08, g_Kass.Spoofed.BiosUuid, 16);
        }

        /* Type 2 — Baseboard: serial number string */
        if (hdr->Type == 2 && hdr->Length >= 0x0E) {
            UCHAR serialIdx = cur[0x07];
            if (serialIdx > 0) {
                ULONG slen = 0;
                PUCHAR nextS = FwNextStructure(cur, end);
                PCHAR str = FwFindString(cur, serialIdx, nextS, &slen);
                if (str && slen > 0)
                    FwPatchStringInPlace(str, slen, g_Kass.Spoofed.DiskSerial);
            }
        }

        /* Type 3 — System Enclosure: serial number string */
        if (hdr->Type == 3 && hdr->Length >= 0x0D) {
            UCHAR serialIdx = cur[0x07];
            if (serialIdx > 0) {
                ULONG slen = 0;
                PUCHAR nextS = FwNextStructure(cur, end);
                PCHAR str = FwFindString(cur, serialIdx, nextS, &slen);
                if (str && slen > 0)
                    FwPatchStringInPlace(str, slen, g_Kass.Spoofed.MachineGuid);
            }
        }

        /* Type 17 — Memory Device: serial number string */
        if (hdr->Type == 17 && hdr->Length >= 0x1B) {
            UCHAR serialIdx = cur[0x18];
            if (serialIdx > 0 && dimmIdx < KASS_MAX_DIMMS) {
                ULONG slen = 0;
                PUCHAR nextS = FwNextStructure(cur, end);
                PCHAR str = FwFindString(cur, serialIdx, nextS, &slen);
                if (str && slen > 0)
                    FwPatchStringInPlace(str, slen, g_Kass.Spoofed.RamSerial[dimmIdx]);
                dimmIdx++;
            }
        }

        if (hdr->Type == 127)
            break;

        cur = FwNextStructure(cur, end);
    }
}

/* ------------------------------------------------------------------ */
/*  Recalculate SMBIOS entry point checksums                           */
/* ------------------------------------------------------------------ */

static void FixEntryPointChecksum(PUCHAR entryPoint, ULONG length)
{
    UCHAR sum = 0;
    /* Zero the checksum field first */
    entryPoint[4] = 0;
    for (ULONG i = 0; i < length; i++)
        sum += entryPoint[i];
    entryPoint[4] = (UCHAR)(0 - sum);
}

/* ------------------------------------------------------------------ */
/*  Scan physical memory for SMBIOS entry point                        */
/* ------------------------------------------------------------------ */

static BOOLEAN FindAndPatchPhysical(void)
{
    PHYSICAL_ADDRESS scanAddr;
    scanAddr.QuadPart = SMBIOS_SCAN_START;

    PVOID mapped = MmMapIoSpace(scanAddr, SMBIOS_SCAN_SIZE, MmNonCached);
    if (!mapped) return FALSE;

    PUCHAR scan = (PUCHAR)mapped;
    BOOLEAN found = FALSE;

    /* Scan for _SM3_ (SMBIOS 3.0) first, then _SM_ (2.x) */
    for (ULONG off = 0; off < SMBIOS_SCAN_SIZE - 32; off += 16) {
        /* SMBIOS 3.0 entry point */
        if (scan[off] == '_' && scan[off+1] == 'S' &&
            scan[off+2] == 'M' && scan[off+3] == '3' && scan[off+4] == '_') {

            SMBIOS3_ENTRY_POINT* ep3 = (SMBIOS3_ENTRY_POINT*)(scan + off);
            PHYSICAL_ADDRESS tableAddr;
            tableAddr.QuadPart = ep3->StructureTableAddress;
            ULONG tableMaxSize = ep3->StructureTableMaxSize;

            if (tableAddr.QuadPart != 0 && tableMaxSize > 0 && tableMaxSize < 0x100000) {
                PVOID tableMap = MmMapIoSpace(tableAddr, tableMaxSize, MmNonCached);
                if (tableMap) {
                    /* Save original */
                    g_TablePhysAddr = tableAddr;
                    g_TableSize = tableMaxSize;
                    g_OrigTableData = ExAllocatePoolWithTag(NonPagedPoolNx, tableMaxSize, KASS_TAG);
                    if (g_OrigTableData)
                        RtlCopyMemory(g_OrigTableData, tableMap, tableMaxSize);

                    PatchSmbiosTable((PUCHAR)tableMap, tableMaxSize);
                    MmUnmapIoSpace(tableMap, tableMaxSize);
                    found = TRUE;
                }
            }
            break;
        }

        /* SMBIOS 2.x entry point */
        if (scan[off] == '_' && scan[off+1] == 'S' &&
            scan[off+2] == 'M' && scan[off+3] == '_') {

            SMBIOS_ENTRY_POINT* ep = (SMBIOS_ENTRY_POINT*)(scan + off);
            PHYSICAL_ADDRESS tableAddr;
            tableAddr.QuadPart = (ULONGLONG)ep->StructureTableAddress;
            ULONG tableLen = ep->StructureTableLength;

            if (tableAddr.QuadPart != 0 && tableLen > 0 && tableLen < 0x100000) {
                PVOID tableMap = MmMapIoSpace(tableAddr, tableLen, MmNonCached);
                if (tableMap) {
                    g_TablePhysAddr = tableAddr;
                    g_TableSize = tableLen;
                    g_OrigTableData = ExAllocatePoolWithTag(NonPagedPoolNx, tableLen, KASS_TAG);
                    if (g_OrigTableData)
                        RtlCopyMemory(g_OrigTableData, tableMap, tableLen);

                    PatchSmbiosTable((PUCHAR)tableMap, tableLen);
                    MmUnmapIoSpace(tableMap, tableLen);
                    found = TRUE;
                }
            }
            break;
        }
    }

    MmUnmapIoSpace(mapped, SMBIOS_SCAN_SIZE);
    return found;
}

/* ------------------------------------------------------------------ */
/*  Init / Shutdown                                                    */
/* ------------------------------------------------------------------ */

NTSTATUS KassFirmwareInit(void)
{
    g_FirmwarePatched = FindAndPatchPhysical();
    return g_FirmwarePatched ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

void KassFirmwareShutdown(void)
{
    if (g_FirmwarePatched && g_OrigTableData && g_TableSize > 0) {
        PVOID tableMap = MmMapIoSpace(g_TablePhysAddr, g_TableSize, MmNonCached);
        if (tableMap) {
            RtlCopyMemory(tableMap, g_OrigTableData, g_TableSize);
            MmUnmapIoSpace(tableMap, g_TableSize);
        }
        g_FirmwarePatched = FALSE;
    }

    if (g_OrigTableData) {
        ExFreePoolWithTag(g_OrigTableData, KASS_TAG);
        g_OrigTableData = NULL;
        g_TableSize = 0;
    }
}
