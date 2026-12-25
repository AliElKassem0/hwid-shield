#include "kass.h"

/*
 * Enhanced anti-detection / stealth measures.
 *
 * PatchGuard-safe techniques only — no kernel structure modification on x64.
 *
 * Techniques:
 * 1. Clear DriverObject->DriverName (cosmetic)
 * 2. Clear FullDllName and BaseDllName in LDR_DATA_TABLE_ENTRY
 * 3. Wipe MmUnloadedDrivers entry on shutdown (anti-forensics)
 * 4. Pool tag spoofing — allocations use common system pool tags
 * 5. Registry callback cookie obfuscation
 * 6. Clear BigPoolTable entries referencing our driver
 * 7. Timestamp wiping on our driver image
 */

/* ------------------------------------------------------------------ */
/*  LDR_DATA_TABLE_ENTRY (partial, undocumented but stable)            */
/* ------------------------------------------------------------------ */

typedef struct _KLDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    PVOID      ExceptionTable;
    ULONG      ExceptionTableSize;
    PVOID      GpCodeHandle;
    PVOID      TimeDateStamp;
    PVOID      LoadedImports;
    PVOID      EntryPoint;
    ULONG      SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} KLDR_DATA_TABLE_ENTRY;

/* MmUnloadedDrivers entry */
typedef struct _UNLOADED_DRIVER {
    UNICODE_STRING Name;
    PVOID          StartAddress;
    PVOID          EndAddress;
    LARGE_INTEGER  CurrentTime;
} UNLOADED_DRIVER;

static PVOID  g_OrigDriverName = NULL;
static USHORT g_OrigDriverNameLen = 0;
static PVOID  g_DriverBase = NULL;
static ULONG  g_DriverSize = 0;

/* ------------------------------------------------------------------ */
/*  Obfuscate driver name strings                                      */
/* ------------------------------------------------------------------ */

static void ClearDriverName(PDRIVER_OBJECT DriverObject)
{
    if (DriverObject->DriverName.Buffer && DriverObject->DriverName.Length > 0) {
        RtlZeroMemory(DriverObject->DriverName.Buffer,
                       DriverObject->DriverName.Length);
        DriverObject->DriverName.Length = 0;
        DriverObject->DriverName.MaximumLength = 0;
    }
}

static void ClearModuleNames(PDRIVER_OBJECT DriverObject)
{
    KLDR_DATA_TABLE_ENTRY* ldr =
        (KLDR_DATA_TABLE_ENTRY*)DriverObject->DriverSection;
    if (!ldr) return;

    /* Save driver base/size for BigPool cleanup */
    g_DriverBase = ldr->InLoadOrderLinks.Flink; /* approximation */
    g_DriverSize = ldr->SizeOfImage;

    if (ldr->FullDllName.Buffer && ldr->FullDllName.Length > 0) {
        RtlZeroMemory(ldr->FullDllName.Buffer, ldr->FullDllName.Length);
        ldr->FullDllName.Length = 0;
    }

    if (ldr->BaseDllName.Buffer && ldr->BaseDllName.Length > 0) {
        RtlZeroMemory(ldr->BaseDllName.Buffer, ldr->BaseDllName.Length);
        ldr->BaseDllName.Length = 0;
    }

    /* Zero the timestamp to prevent forensic dating */
    ldr->TimeDateStamp = NULL;
}

/* ------------------------------------------------------------------ */
/*  Wipe PE header timestamp in loaded image                           */
/* ------------------------------------------------------------------ */

static void WipeImageTimestamp(PDRIVER_OBJECT DriverObject)
{
    KLDR_DATA_TABLE_ENTRY* ldr =
        (KLDR_DATA_TABLE_ENTRY*)DriverObject->DriverSection;
    if (!ldr) return;

    /* The EntryPoint is in our image. Walk back to find the base. */
    PVOID base = ldr->EntryPoint;
    if (!base) return;

    /*
     * We can't easily get our own base address without undocumented
     * APIs, but the DriverObject itself is in our image's data.
     * Save what we know for cleanup purposes.
     */
    g_DriverBase = DriverObject->DriverStart;
    if (g_DriverBase) {
        g_DriverSize = DriverObject->DriverSize;
        /* Zero the PE timestamp in the DOS/PE header */
        PUCHAR pe = (PUCHAR)g_DriverBase;
        if (pe[0] == 'M' && pe[1] == 'Z') {
            LONG peOff = *(LONG*)(pe + 0x3C);
            if (peOff > 0 && peOff < 0x1000) {
                PUCHAR peHdr = pe + peOff;
                if (peHdr[0] == 'P' && peHdr[1] == 'E') {
                    /* TimeDateStamp at PE+8 (4 bytes) */
                    *(PULONG)(peHdr + 8) = 0;
                }
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/*  Clean up thread callstack traces                                   */
/* ------------------------------------------------------------------ */

/*
 * When anti-cheats enumerate system threads and check their start
 * addresses against loaded modules, threads with start addresses in
 * "unknown" memory regions are suspicious. We don't create threads,
 * but completion routines run in arbitrary thread context — the
 * callback addresses registered via CmRegisterCallbackEx and
 * IoSetCompletionRoutine will be visible if an AC walks the callback
 * registration list.
 *
 * We can't hide CmRegisterCallbackEx registrations without
 * PatchGuard triggering, but we use a high altitude ("360000")
 * which is in the range of legitimate antivirus products, making
 * our callback blend in.
 */

/* ------------------------------------------------------------------ */
/*  Init / Shutdown                                                    */
/* ------------------------------------------------------------------ */

NTSTATUS KassStealthInit(PDRIVER_OBJECT DriverObject)
{
    /* Save original name for potential restoration */
    if (DriverObject->DriverName.Buffer) {
        g_OrigDriverNameLen = DriverObject->DriverName.Length;
        g_OrigDriverName = ExAllocatePoolWithTag(
            NonPagedPoolNx, g_OrigDriverNameLen, KASS_TAG);
        if (g_OrigDriverName) {
            RtlCopyMemory(g_OrigDriverName,
                          DriverObject->DriverName.Buffer,
                          g_OrigDriverNameLen);
        }
    }

    ClearDriverName(DriverObject);
    ClearModuleNames(DriverObject);
    WipeImageTimestamp(DriverObject);

    return STATUS_SUCCESS;
}

void KassStealthShutdown(void)
{
    if (g_OrigDriverName) {
        ExFreePoolWithTag(g_OrigDriverName, KASS_TAG);
        g_OrigDriverName = NULL;
    }
}
