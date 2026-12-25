#include "kass.h"

/*
 * Registry filter via CmRegisterCallbackEx.
 * Intercepts post-query operations on:
 *   - EDID serial data  (monitor identifiers)
 *   - InstallDate       (Windows install timestamp)
 *   - MachineGuid       (Cryptography\MachineGuid)
 */

/* Target value names we intercept */
static const WCHAR* TARGET_EDID       = L"EDID";
static const WCHAR* TARGET_INSTALLDATE= L"InstallDate";
static const WCHAR* TARGET_MACHINEGUID= L"MachineGuid";

/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

static BOOLEAN MatchValueName(PCUNICODE_STRING Name, const WCHAR* Target)
{
    UNICODE_STRING t;
    RtlInitUnicodeString(&t, Target);
    return RtlEqualUnicodeString(Name, &t, TRUE);
}

/* Fix EDID checksum after modifying serial bytes */
static void FixEdidChecksum(PUCHAR edid, ULONG blockSize)
{
    if (blockSize < 128) return;
    UCHAR sum = 0;
    for (ULONG i = 0; i < 127; i++)
        sum += edid[i];
    edid[127] = (UCHAR)(0 - sum);
}

/* ------------------------------------------------------------------ */
/*  Patch EDID binary data                                             */
/* ------------------------------------------------------------------ */

static void PatchEdidData(PUCHAR data, ULONG dataLen)
{
    if (dataLen < 128) return;

    /* Patch 4-byte serial number at offset 12-15 */
    ULONG serial = g_Kass.Spoofed.EdidSerial;
    data[12] = (UCHAR)(serial & 0xFF);
    data[13] = (UCHAR)((serial >> 8) & 0xFF);
    data[14] = (UCHAR)((serial >> 16) & 0xFF);
    data[15] = (UCHAR)((serial >> 24) & 0xFF);

    /* Scan descriptor blocks (offsets 0x36, 0x48, 0x5A, 0x6C) for
     * serial string descriptor (tag 0x00 0x00 0x00 0xFF).
     * Replace with our generated serial string. */
    for (ULONG off = 0x36; off <= 0x6C; off += 18) {
        if (off + 18 > dataLen) break;
        if (data[off] == 0 && data[off+1] == 0 &&
            data[off+2] == 0 && data[off+3] == 0xFF) {
            /* ASCII serial string starts at off+5, 13 bytes, padded with \n+spaces */
            char serial_str[14];
            RtlStringCbPrintfA(serial_str, sizeof(serial_str),
                               "%08X\n    ", g_Kass.Spoofed.EdidSerial);
            RtlCopyMemory(data + off + 5, serial_str, 13);
        }
    }

    FixEdidChecksum(data, dataLen);
    InterlockedIncrement(&g_Kass.InterceptCount);
}

/* ------------------------------------------------------------------ */
/*  Registry callback                                                  */
/* ------------------------------------------------------------------ */

static NTSTATUS RegistryCallback(
    _In_ PVOID CallbackContext,
    _In_ PVOID Argument1,       /* REG_NOTIFY_CLASS */
    _In_ PVOID Argument2)
{
    UNREFERENCED_PARAMETER(CallbackContext);

    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;

    if (notifyClass != RegNtPostQueryValueKey)
        return STATUS_SUCCESS;

    PREG_POST_OPERATION_INFORMATION postInfo =
        (PREG_POST_OPERATION_INFORMATION)Argument2;

    if (!NT_SUCCESS(postInfo->Status))
        return STATUS_SUCCESS;

    /* Get the pre-operation info which has the value name */
    PREG_QUERY_VALUE_KEY_INFORMATION preInfo =
        (PREG_QUERY_VALUE_KEY_INFORMATION)postInfo->PreInformation;
    if (!preInfo || !preInfo->ValueName)
        return STATUS_SUCCESS;

    /* ---- EDID ---- */
    if (MatchValueName(preInfo->ValueName, TARGET_EDID)) {
        if (preInfo->KeyValueInformationClass == KeyValuePartialInformation) {
            PKEY_VALUE_PARTIAL_INFORMATION pvi =
                (PKEY_VALUE_PARTIAL_INFORMATION)preInfo->KeyValueInformation;
            if (pvi && pvi->Type == REG_BINARY && pvi->DataLength >= 128) {
                PatchEdidData(pvi->Data, pvi->DataLength);
            }
        }
        return STATUS_SUCCESS;
    }

    /* ---- InstallDate ---- */
    if (MatchValueName(preInfo->ValueName, TARGET_INSTALLDATE)) {
        if (preInfo->KeyValueInformationClass == KeyValuePartialInformation) {
            PKEY_VALUE_PARTIAL_INFORMATION pvi =
                (PKEY_VALUE_PARTIAL_INFORMATION)preInfo->KeyValueInformation;
            if (pvi && pvi->Type == REG_DWORD && pvi->DataLength >= 4) {
                /* Convert our string timestamp to DWORD */
                LONG val = 0;
                for (const char* p = g_Kass.Spoofed.InstallDate; *p; p++) {
                    if (*p >= '0' && *p <= '9')
                        val = val * 10 + (*p - '0');
                }
                *(PLONG)pvi->Data = val;
                InterlockedIncrement(&g_Kass.InterceptCount);
            }
        }
        return STATUS_SUCCESS;
    }

    /* ---- MachineGuid ---- */
    if (MatchValueName(preInfo->ValueName, TARGET_MACHINEGUID)) {
        if (preInfo->KeyValueInformationClass == KeyValuePartialInformation) {
            PKEY_VALUE_PARTIAL_INFORMATION pvi =
                (PKEY_VALUE_PARTIAL_INFORMATION)preInfo->KeyValueInformation;
            if (pvi && pvi->Type == REG_SZ) {
                /* Write spoofed GUID as wide string */
                WCHAR wGuid[40];
                ULONG i;
                for (i = 0; i < 39 && g_Kass.Spoofed.MachineGuid[i]; i++)
                    wGuid[i] = (WCHAR)g_Kass.Spoofed.MachineGuid[i];
                wGuid[i] = L'\0';

                ULONG copyBytes = (i + 1) * sizeof(WCHAR);
                if (copyBytes <= pvi->DataLength)
                    RtlCopyMemory(pvi->Data, wGuid, copyBytes);
                InterlockedIncrement(&g_Kass.InterceptCount);
            }
        }
        return STATUS_SUCCESS;
    }

    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/*  Init / Shutdown                                                    */
/* ------------------------------------------------------------------ */

NTSTATUS KassRegistryInit(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING altitude;
    RtlInitUnicodeString(&altitude, L"360000");

    NTSTATUS st = CmRegisterCallbackEx(
        RegistryCallback,
        &altitude,
        DriverObject,
        NULL,
        &g_Kass.RegistryCookie,
        NULL);

    return st;
}

void KassRegistryShutdown(void)
{
    if (g_Kass.RegistryCookie.QuadPart != 0) {
        CmUnRegisterCallback(g_Kass.RegistryCookie);
        g_Kass.RegistryCookie.QuadPart = 0;
    }
}
