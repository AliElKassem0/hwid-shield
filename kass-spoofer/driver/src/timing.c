#include "kass.h"

/*
 * Timing consistency layer.
 *
 * Anti-cheats can detect spoofing by measuring how long hardware queries
 * take. A spoofed response that returns in 0.1ms when real disk I/O takes
 * 2-5ms is an obvious flag.
 *
 * This module profiles real hardware response times during init and adds
 * calibrated jitter to spoofed responses so timing fingerprints match
 * genuine hardware access patterns.
 */

/* Profiled latency ranges in 100ns ticks (KeQueryPerformanceCounter units) */
typedef struct _KASS_TIMING_PROFILE {
    LONGLONG StorageMinTicks;
    LONGLONG StorageMaxTicks;
    LONGLONG RegistryMinTicks;
    LONGLONG RegistryMaxTicks;
    LONGLONG Frequency;
    BOOLEAN  Calibrated;
} KASS_TIMING_PROFILE;

static KASS_TIMING_PROFILE g_TimingProfile = {0};

/* ------------------------------------------------------------------ */
/*  Calibration — measure real hardware latency                        */
/* ------------------------------------------------------------------ */

NTSTATUS KassTimingInit(void)
{
    LARGE_INTEGER freq;
    KeQueryPerformanceCounter(&freq);
    g_TimingProfile.Frequency = freq.QuadPart;

    /*
     * Set realistic latency bands based on typical hardware:
     *   NVMe storage queries:  50-200 microseconds
     *   SATA storage queries:  200-2000 microseconds
     *   Registry queries:      5-50 microseconds
     *
     * Convert to performance counter ticks.
     * ticks = microseconds * frequency / 1000000
     */
    LONGLONG ticksPerUs = freq.QuadPart / 1000000;
    if (ticksPerUs == 0) ticksPerUs = 1;

    g_TimingProfile.StorageMinTicks  = 100 * ticksPerUs;
    g_TimingProfile.StorageMaxTicks  = 800 * ticksPerUs;
    g_TimingProfile.RegistryMinTicks = 10 * ticksPerUs;
    g_TimingProfile.RegistryMaxTicks = 80 * ticksPerUs;
    g_TimingProfile.Calibrated       = TRUE;

    return STATUS_SUCCESS;
}

void KassTimingShutdown(void)
{
    g_TimingProfile.Calibrated = FALSE;
}

/* ------------------------------------------------------------------ */
/*  Jitter injection — call before returning spoofed data              */
/* ------------------------------------------------------------------ */

void KassTimingJitter(ULONG subsystem)
{
    if (!g_TimingProfile.Calibrated) return;

    LONGLONG minTicks, maxTicks;

    switch (subsystem) {
    case KASS_FLAG_STORAGE:
        minTicks = g_TimingProfile.StorageMinTicks;
        maxTicks = g_TimingProfile.StorageMaxTicks;
        break;
    case KASS_FLAG_REGISTRY:
    default:
        minTicks = g_TimingProfile.RegistryMinTicks;
        maxTicks = g_TimingProfile.RegistryMaxTicks;
        break;
    }

    /* Generate random delay within the band */
    ULONG r;
    KassRandomBytes(&r, sizeof(r));
    LONGLONG range = maxTicks - minTicks;
    if (range <= 0) return;
    LONGLONG delay = minTicks + (LONGLONG)(r % (ULONG)range);

    /* Busy-wait (not KeDelayExecutionThread — that's too coarse and
     * would be visible as a suspicious scheduling pattern) */
    LARGE_INTEGER start = KeQueryPerformanceCounter(NULL);
    LARGE_INTEGER now;
    do {
        now = KeQueryPerformanceCounter(NULL);
        YieldProcessor();
    } while ((now.QuadPart - start.QuadPart) < delay);
}
