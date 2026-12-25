#include "kass.h"

/*
 * Registry filter via CmRegisterCallbackEx.
 * Intercepts post-query operations on:
 *   - EDID serial data  (monitor identifiers)
 *   - InstallDate       (Windows install timestamp)
 *   - MachineGuid       (Cryptography\MachineGuid)
 */

/* Target value names we intercept */
static const WCHAR* TARGET_EDID          = L"EDID";
static const WCHAR* TARGET_INSTALLDATE   = L"InstallDate";
static const WCHAR* TARGET_MACHINEGUID   = L"MachineGuid";
static const WCHAR* TARGET_PRODUCTID     = L"ProductId";
static const WCHAR* TARGET_HWPROFILEID   = L"HwProfileGuid";
static const WCHAR* TARGET_BIOSSERIAL    = L"SystemBiosVersion";
static const WCHAR* TARGET_BIOSDATE      = L"SystemBiosDate";
static const WCHAR* TARGET_SMBIOSUUID    = L"ComputerHardwareId";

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
    if (MatchValueName(preInfo->ValueName, TARGET_MACHINEGUID) ||
        MatchValueName(preInfo->ValueName, TARGET_HWPROFILEID)) {
        if (preInfo->KeyValueInformationClass == KeyValuePartialInformation) {
            PKEY_VALUE_PARTIAL_INFORMATION pvi =
                (PKEY_VALUE_PARTIAL_INFORMATION)preInfo->KeyValueInformation;
            if (pvi && pvi->Type == REG_SZ) {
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

    /* ---- ProductId (Windows product ID, used as fingerprint) ---- */
    if (MatchValueName(preInfo->ValueName, TARGET_PRODUCTID)) {
        if (preInfo->KeyValueInformationClass == KeyValuePartialInformation) {
            PKEY_VALUE_PARTIAL_INFORMATION pvi =
                (PKEY_VALUE_PARTIAL_INFORMATION)preInfo->KeyValueInformation;
            if (pvi && pvi->Type == REG_SZ && pvi->DataLength >= 20 * sizeof(WCHAR)) {
                WCHAR fakeId[24];
                UCHAR r[12];
                KassRandomBytes(r, sizeof(r));
                RtlStringCbPrintfW(fakeId, sizeof(fakeId),
                    L"%05u-OEM-%07u-%05u",
                    (ULONG)(r[0] | (r[1] << 8)) % 100000,
                    (ULONG)(r[2] | (r[3] << 8) | (r[4] << 16)) % 10000000,
                    (ULONG)(r[5] | (r[6] << 8)) % 100000);
                ULONG copyBytes = 23 * sizeof(WCHAR);
                if (copyBytes <= pvi->DataLength)
                    RtlCopyMemory(pvi->Data, fakeId, copyBytes);
                InterlockedIncrement(&g_Kass.InterceptCount);
            }
        }
        return STATUS_SUCCESS;
    }

    /* ---- ComputerHardwareId (SMBIOS UUID as string, queried by some ACs) ---- */
    if (MatchValueName(preInfo->ValueName, TARGET_SMBIOSUUID)) {
        if (preInfo->KeyValueInformationClass == KeyValuePartialInformation) {
            PKEY_VALUE_PARTIAL_INFORMATION pvi =
                (PKEY_VALUE_PARTIAL_INFORMATION)preInfo->KeyValueInformation;
            if (pvi && pvi->Type == REG_SZ) {
                WCHAR wUuid[40];
                PUCHAR u = g_Kass.Spoofed.BiosUuid;
                RtlStringCbPrintfW(wUuid, sizeof(wUuid),
                    L"{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                    u[0],u[1],u[2],u[3], u[4],u[5], u[6],u[7],
                    u[8],u[9], u[10],u[11],u[12],u[13],u[14],u[15]);
                ULONG copyBytes = 39 * sizeof(WCHAR);
                if (copyBytes <= pvi->DataLength)
                    RtlCopyMemory(pvi->Data, wUuid, copyBytes);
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
    static const WCHAR* altitudes[] = {
        L"360000", L"320000", L"380000", L"300000", L"400000"
    };

    NTSTATUS st = STATUS_UNSUCCESSFUL;
    for (int i = 0; i < 5; i++) {
        UNICODE_STRING altitude;
        RtlInitUnicodeString(&altitude, altitudes[i]);

        st = CmRegisterCallbackEx(
            RegistryCallback,
            &altitude,
            DriverObject,
            NULL,
            &g_Kass.RegistryCookie,
            NULL);
        if (NT_SUCCESS(st))
            return st;
    }

    return st;
}

void KassRegistryShutdown(void)
{
    if (g_Kass.RegistryCookie.QuadPart != 0) {
        CmUnRegisterCallback(g_Kass.RegistryCookie);
        g_Kass.RegistryCookie.QuadPart = 0;
    }
}
