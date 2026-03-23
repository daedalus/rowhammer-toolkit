/*
 * hammer_core.c — rootless rowhammer primitives
 *
 * Bank detection via DRAMA timing side-channel — no /proc/self/pagemap needed.
 * Same-bank pairs cause measurable DRAM row activation conflicts (~2x slower).
 *
 * Supports x86_64 and ARM64 architectures.
 *
 * Build:
 *   gcc -O2 -shared -fPIC -o hammer_core.so hammer_core.c
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdio.h>

/* ── Architecture detection ───────────────────────────────────────────── */

#if defined(__x86_64__) || defined(_M_X64)
    #define ARCH_X86_64 1
    #define ARCH_ARM64 0
#elif defined(__aarch64__) || defined(_M_ARM64)
    #define ARCH_X86_64 0
    #define ARCH_ARM64 1
#else
    #define ARCH_X86_64 0
    #define ARCH_ARM64 0
#endif

/* ── Cache primitives ───────────────────────────────────────────────── */

#if ARCH_X86_64

static int has_clflushopt = 0;

__attribute__((constructor))
static void detect_cpu_features(void) {
    unsigned int eax, ebx, ecx, edx;
    __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1), "c"(0));
    has_clflushopt = (ecx & (1 << 23)) != 0;
}

static inline void cache_flush(volatile void *addr) {
    if (has_clflushopt) {
        asm volatile("clflushopt (%0)" :: "r"(addr) : "memory");
    } else {
        asm volatile("clflush (%0)" :: "r"(addr) : "memory");
    }
}

static inline void mfence(void) { asm volatile("mfence" ::: "memory"); }
static inline void lfence(void) { asm volatile("lfence" ::: "memory"); }
static inline void isb(void) { asm volatile("isb" ::: "memory"); }

static inline uint64_t rdtsc(void) {
    uint32_t lo, hi;
    asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

#elif ARCH_ARM64

static inline void cache_flush(volatile void *addr) {
    asm volatile("dc ivac, %0" :: "r"(addr) : "memory");
}

static inline void mfence(void) { asm volatile("dmb sy" ::: "memory"); }
static inline void lfence(void) { asm volatile("dmb sy" ::: "memory"); }
static inline void isb(void) { asm volatile("isb" ::: "memory"); }

static inline uint64_t rdtsc(void) {
    uint64_t t;
    asm volatile("mrs %0, cntvct_el0" : "=r"(t));
    return t;
}

#else

#error "Unsupported architecture. Only x86_64 and ARM64 are supported."

#endif

/* ── Timing oracle ──────────────────────────────────────────────────── */

/*
 * time_pair_cycles:
 *   Flush both → access both → measure total cycles.
 *   Same DRAM bank  → row conflict → ~2x slower.
 *   Different banks → parallel access → fast.
 */
uint64_t time_pair_cycles(volatile uint8_t *a, volatile uint8_t *b) {
    cache_flush(a); cache_flush(b); mfence(); lfence();
    uint64_t t0 = rdtsc();
    (void)*a; (void)*b;
    lfence();
    return rdtsc() - t0;
}

/* Median of N samples (robust against scheduling noise). */
static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(uint64_t *)a, y = *(uint64_t *)b;
    return (x > y) - (x < y);
}

uint64_t measure_pair_median(volatile uint8_t *a, volatile uint8_t *b,
                              uint32_t samples) {
    uint64_t *buf = malloc(samples * sizeof(uint64_t));
    if (!buf) return UINT64_MAX;
    for (uint32_t i = 0; i < samples; i++)
        buf[i] = time_pair_cycles(a, b);
    qsort(buf, samples, sizeof(uint64_t), cmp_u64);
    uint64_t med = buf[samples / 2];
    free(buf);
    return med;
}

/* ── Hammer loops ───────────────────────────────────────────────────── */

uint64_t hammer_pair(volatile uint8_t *a, volatile uint8_t *b,
                     uint64_t iterations) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (uint64_t i = 0; i < iterations; i++) {
        (void)*a; (void)*b;
        cache_flush(a); cache_flush(b);
        mfence();
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    return (t1.tv_sec - t0.tv_sec) * 1000000000ULL + (t1.tv_nsec - t0.tv_nsec);
}

uint64_t hammer_single(volatile uint8_t *a, uint64_t iterations) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (uint64_t i = 0; i < iterations; i++) {
        (void)*a; cache_flush(a); mfence();
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    return (t1.tv_sec - t0.tv_sec) * 1000000000ULL + (t1.tv_nsec - t0.tv_nsec);
}

/* N-sided hammer — rotates through arbitrary aggressor set. */
uint64_t hammer_many(void **addrs, uint32_t n, uint64_t iterations) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (uint64_t i = 0; i < iterations; i++) {
        for (uint32_t j = 0; j < n; j++) (void)*(volatile uint8_t *)addrs[j];
        for (uint32_t j = 0; j < n; j++) cache_flush(addrs[j]);
        mfence();
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    return (t1.tv_sec - t0.tv_sec) * 1000000000ULL + (t1.tv_nsec - t0.tv_nsec);
}

/* ── Flip scanner ───────────────────────────────────────────────────── */

uint64_t scan_flips(volatile uint8_t *base, uint64_t length,
                    uint8_t expected,
                    uint64_t *out_offsets, uint8_t *out_values,
                    uint64_t max_results) {
    uint64_t count = 0;
    for (uint64_t i = 0; i < length && count < max_results; i++) {
        uint8_t v = base[i];
        if (v != expected) {
            out_offsets[count] = i;
            out_values[count]  = v;
            count++;
        }
    }
    return count;
}
