#include "kass.h"
#include <bcrypt.h>

/* ------------------------------------------------------------------ */
/*  Private state                                                      */
/* ------------------------------------------------------------------ */

static BCRYPT_ALG_HANDLE g_RngAlg  = NULL;
static ULONG             g_LcgSeed = 0;

/* Linear congruential fallback (never used on modern Windows) */
static void LcgFill(PUCHAR buf, ULONG len)
{
    ULONG s = g_LcgSeed ? g_LcgSeed
                        : (ULONG)KeQueryPerformanceCounter(NULL).LowPart;
    for (ULONG i = 0; i < len; i++) {
        s = s * 1103515245u + 12345u;
        buf[i] = (UCHAR)(s >> 16);
    }
    g_LcgSeed = s;
}

/* ------------------------------------------------------------------ */
/*  Init / Shutdown                                                    */
/* ------------------------------------------------------------------ */

NTSTATUS KassRandomInit(ULONG Seed)
{
    g_LcgSeed = Seed;

    NTSTATUS st = BCryptOpenAlgorithmProvider(
        &g_RngAlg, BCRYPT_RNG_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(st))
        g_RngAlg = NULL;              /* will fall back to LCG */

    return STATUS_SUCCESS;            /* never fatal            */
}

void KassRandomShutdown(void)
{
    if (g_RngAlg) {
        BCryptCloseAlgorithmProvider(g_RngAlg, 0);
        g_RngAlg = NULL;
    }
}

void KassRandomBytes(PVOID Buffer, ULONG Length)
{
    if (g_RngAlg) {
        BCryptGenRandom(g_RngAlg, (PUCHAR)Buffer, Length, 0);
    } else {
        LcgFill((PUCHAR)Buffer, Length);
    }
}

/* ------------------------------------------------------------------ */
/*  Disk serial — vendor-realistic patterns                            */
/* ------------------------------------------------------------------ */

static const char* g_DiskPrefixes[] = {
    "WD-WMC", "WD-WXJ", "S3Y9N", "ZJV0", "CVPF", "KXG6", "CT", "MZNL"
};
#define DISK_PREFIX_COUNT (sizeof(g_DiskPrefixes)/sizeof(g_DiskPrefixes[0]))

void KassRandomDiskSerial(PCHAR Buf, ULONG Size)
{
    static const char hex[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    UCHAR r[20];
    KassRandomBytes(r, sizeof(r));

    ULONG pi = r[0] % DISK_PREFIX_COUNT;
    const char* prefix = g_DiskPrefixes[pi];

    RtlStringCbCopyA(Buf, Size, prefix);
    SIZE_T plen;
    RtlStringCbLengthA(Buf, Size, &plen);

    ULONG total = (ULONG)plen + 8;
    if (total >= Size) total = Size - 1;

    for (ULONG i = (ULONG)plen; i < total; i++)
        Buf[i] = hex[r[1 + i - (ULONG)plen] % (sizeof(hex) - 1)];
    Buf[total] = '\0';
}

/* ------------------------------------------------------------------ */
/*  UUID v4                                                            */
/* ------------------------------------------------------------------ */

void KassRandomUuid(PUCHAR Uuid16)
{
    KassRandomBytes(Uuid16, 16);
    Uuid16[6] = (Uuid16[6] & 0x0F) | 0x40;   /* version  4 */
    Uuid16[8] = (Uuid16[8] & 0x3F) | 0x80;   /* variant  1 */
}

/* ------------------------------------------------------------------ */
/*  MAC address — real NIC OUIs, unique per adapter                    */
/* ------------------------------------------------------------------ */

static const UCHAR g_NicOuis[][3] = {
    {0x00,0x1B,0x21}, {0x3C,0x97,0x0E}, {0x9C,0xB6,0xD0},  /* Intel    */
    {0xA0,0x36,0x9F}, {0x00,0xE0,0x4C}, {0x28,0x6E,0xD4},  /* Realtek  */
    {0x48,0x5B,0x39}, {0xFC,0xAA,0x14},                     /* Qual/Kil */
};
#define NIC_OUI_COUNT (sizeof(g_NicOuis)/sizeof(g_NicOuis[0]))

void KassRandomMac(PUCHAR Mac6, ULONG AdapterIndex)
{
    UCHAR r[8];
    KassRandomBytes(r, sizeof(r));

    ULONG oi = (r[0] + AdapterIndex) % NIC_OUI_COUNT;
    Mac6[0] = g_NicOuis[oi][0];
    Mac6[1] = g_NicOuis[oi][1];
    Mac6[2] = g_NicOuis[oi][2];
    Mac6[3] = r[1] ^ (UCHAR)(AdapterIndex * 37);
    Mac6[4] = r[2];
    Mac6[5] = r[3];
    Mac6[0] &= 0xFE;   /* unicast — do NOT set locally-administered bit */
}

/* ------------------------------------------------------------------ */
/*  GPU hardware ID — valid PCI format                                 */
/* ------------------------------------------------------------------ */

static const struct { USHORT ven; USHORT devs[4]; } g_Gpus[] = {
    { 0x10DE, {0x2684, 0x2786, 0x2204, 0x1F08} },  /* NVIDIA */
    { 0x1002, {0x73BF, 0x7480, 0x744C, 0x73DF} },  /* AMD    */
    { 0x8086, {0x5690, 0x4680, 0x9A49, 0x4628} },  /* Intel  */
};
#define GPU_VENDOR_COUNT (sizeof(g_Gpus)/sizeof(g_Gpus[0]))

void KassRandomGpuId(PWCHAR Buf, ULONG Chars)
{
    UCHAR r[8];
    KassRandomBytes(r, sizeof(r));

    ULONG vi = r[0] % GPU_VENDOR_COUNT;
    ULONG di = r[1] % 4;
    ULONG subsys = ((ULONG)r[2] << 24) | ((ULONG)r[3] << 16) |
                   ((ULONG)r[4] << 8)  |  (ULONG)r[5];
    ULONG rev = r[6] % 10;

    RtlStringCbPrintfW(Buf, Chars * sizeof(WCHAR),
        L"PCI\\VEN_%04X&DEV_%04X&SUBSYS_%08X&REV_%02X",
        (ULONG)g_Gpus[vi].ven, (ULONG)g_Gpus[vi].devs[di], subsys, rev);
}

/* ------------------------------------------------------------------ */
/*  EDID serial (32-bit, non-zero)                                     */
/* ------------------------------------------------------------------ */

void KassRandomEdidSerial(PULONG Serial)
{
    KassRandomBytes(Serial, sizeof(ULONG));
    if (*Serial == 0) *Serial = 1;
}

/* ------------------------------------------------------------------ */
/*  RAM serial — manufacturer-style prefix                             */
/* ------------------------------------------------------------------ */

static const char* g_RamPrefixes[] = {
    "CMK", "KHX", "F4-", "M471", "HMA", "MTA", "KF5", "BL"
};
#define RAM_PREFIX_COUNT (sizeof(g_RamPrefixes)/sizeof(g_RamPrefixes[0]))

void KassRandomRamSerial(PCHAR Buf, ULONG Size, ULONG DimmIndex)
{
    static const char hex[] = "0123456789ABCDEF";
    UCHAR r[16];
    KassRandomBytes(r, sizeof(r));

    ULONG pi = (r[0] + DimmIndex) % RAM_PREFIX_COUNT;
    RtlStringCbCopyA(Buf, Size, g_RamPrefixes[pi]);
    SIZE_T plen;
    RtlStringCbLengthA(Buf, Size, &plen);

    for (ULONG i = 0; i < 8 && (plen + i + 1) < Size; i++)
        Buf[plen + i] = hex[r[1 + i] & 0x0F];
    Buf[plen + 8] = '\0';
}

/* ------------------------------------------------------------------ */
/*  NTFS volume serial (64-bit)                                        */
/* ------------------------------------------------------------------ */

void KassRandomNtfsSerial(PLONGLONG Serial)
{
    KassRandomBytes(Serial, sizeof(LONGLONG));
}

/* ------------------------------------------------------------------ */
/*  Install date — Unix timestamp 1-5 years ago                        */
/* ------------------------------------------------------------------ */

void KassRandomInstallDate(PCHAR Buf, ULONG Size)
{
    UCHAR r[4];
    KassRandomBytes(r, sizeof(r));

    LARGE_INTEGER now;
    KeQuerySystemTime(&now);
    LONGLONG unix = (now.QuadPart - 116444736000000000LL) / 10000000LL;
    ULONG years = 1 + (r[0] % 5);
    unix -= (LONGLONG)years * 365 * 24 * 3600;
    unix += (LONGLONG)(r[1] % 365) * 24 * 3600;

    RtlStringCbPrintfA(Buf, Size, "%lld", unix);
}

/* ------------------------------------------------------------------ */
/*  Machine GUID (registry-style format)                               */
/* ------------------------------------------------------------------ */

void KassRandomMachineGuid(PCHAR Buf, ULONG Size)
{
    UCHAR u[16];
    KassRandomUuid(u);
    RtlStringCbPrintfA(Buf, Size,
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        u[0],u[1],u[2],u[3], u[4],u[5], u[6],u[7],
        u[8],u[9], u[10],u[11],u[12],u[13],u[14],u[15]);
}
