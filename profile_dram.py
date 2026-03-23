#!/usr/bin/env python3
"""
profile_dram.py — DRAM bank geometry profiler
==============================================

Uses timing side-channel (DRAMA technique) to detect which physical address
bits contribute to DRAM bank selection — without needing hardware docs.

Method:
  Two accesses to the *same* bank cause bank conflicts, measurably slower
  than two accesses to *different* banks. We exploit this to reverse-engineer
  the XOR function that maps physical addresses to banks.

Requires:
  - Root (for /proc/self/pagemap)
  - hammer_core.so

References:
  Pessl et al., "DRAMA: Exploiting DRAM Addressing for Cross-CPU Attacks"
  USENIX Security 2016.
"""

import ctypes
import os
import sys
import struct
import mmap
import time
import statistics
from pathlib import Path

PAGE_SIZE = 4096
SAMPLE_COUNT = 200
THRESHOLD_NS = 150   # ns; accesses above this → same bank (bank conflict)

def load_lib():
    so = Path(__file__).parent / "hammer_core.so"
    lib = ctypes.CDLL(str(so))
    lib.time_access_ns.restype  = ctypes.c_uint64
    lib.time_access_ns.argtypes = [ctypes.c_void_p]
    lib.clflush_addr.argtypes   = [ctypes.c_void_p]
    lib.clflush_addr.restype    = None
    return lib


def virt_to_phys(vaddr):
    try:
        with open("/proc/self/pagemap", "rb") as f:
            f.seek((vaddr // PAGE_SIZE) * 8)
            e = struct.unpack("<Q", f.read(8))[0]
            if not (e >> 63 & 1):
                return None
            return (e & ((1 << 55) - 1)) * PAGE_SIZE + (vaddr % PAGE_SIZE)
    except Exception:
        return None


def measure_access_time(lib, addr_a: int, addr_b: int, samples: int = SAMPLE_COUNT) -> float:
    """
    Measure average time (ns) to access addr_a and addr_b in a tight loop.
    Bank conflict → serialised DRAM access → higher latency.
    """
    times = []
    for _ in range(samples):
        lib.clflush_addr(ctypes.c_void_p(addr_a))
        lib.clflush_addr(ctypes.c_void_p(addr_b))
        t0 = time.perf_counter_ns()
        ctypes.c_uint8.from_address(addr_a)
        ctypes.c_uint8.from_address(addr_b)
        t1 = time.perf_counter_ns()
        times.append(t1 - t0)
    return statistics.median(times)


def profile_bank_bits(lib, pages: list, bit_range=(6, 30)) -> list:
    """
    For each candidate bit position b, test whether XOR'ing that bit
    correlates with a timing difference. Bits that produce bank conflicts
    when set together are bank-selection bits.

    Returns sorted list of candidate bank bits.
    """
    if len(pages) < 2:
        print("Need at least 2 resolved pages")
        return []

    print(f"  Profiling {len(pages)} pages, bit range {bit_range[0]}–{bit_range[1]}")
    print(f"  Bank conflict threshold: {THRESHOLD_NS} ns\n")

    # Baseline: two different pages, different bits → no conflict expected
    baseline = measure_access_time(lib, pages[0][0], pages[1][0])
    print(f"  Baseline (different pages): {baseline:.0f} ns")

    bank_bits = []
    for bit in range(bit_range[0], bit_range[1]):
        mask = 1 << bit
        # find two pages that differ only in this bit
        same_bit_pairs  = []
        diff_bit_pairs  = []
        for i, (va_i, pa_i) in enumerate(pages):
            for j, (va_j, pa_j) in enumerate(pages[i+1:], i+1):
                b_i = (pa_i >> bit) & 1
                b_j = (pa_j >> bit) & 1
                if b_i == b_j:
                    same_bit_pairs.append((va_i, va_j))
                else:
                    diff_bit_pairs.append((va_i, va_j))

        if not same_bit_pairs or not diff_bit_pairs:
            continue

        # sample up to 10 pairs each
        def avg_time(pairs):
            t = [measure_access_time(lib, a, b, samples=50) for a, b in pairs[:10]]
            return sum(t) / len(t)

        t_same = avg_time(same_bit_pairs)
        t_diff = avg_time(diff_bit_pairs)
        delta  = t_same - t_diff

        marker = "  ← BANK BIT" if delta > 20 else ""
        print(f"  bit {bit:2d}: same={t_same:6.0f}ns  diff={t_diff:6.0f}ns  Δ={delta:+.0f}ns{marker}")

        if delta > 20:
            bank_bits.append(bit)

    return bank_bits


def main():
    if os.geteuid() != 0:
        print("Must run as root for /proc/self/pagemap")
        sys.exit(1)

    lib = load_lib()

    size = 64 * 1024 * 1024
    buf = mmap.mmap(-1, size, mmap.MAP_ANONYMOUS | mmap.MAP_PRIVATE)
    buf.write(b'\x00' * size)

    buf_ptr = ctypes.addressof(ctypes.c_char.from_buffer(buf))

    print("Resolving physical addresses...")
    pages = []
    for offset in range(0, size, PAGE_SIZE):
        virt = buf_ptr + offset
        phys = virt_to_phys(virt)
        if phys:
            pages.append((virt, phys))

    print(f"Resolved {len(pages)} pages\n")
    print("Profiling DRAM bank XOR function...\n")

    bank_bits = profile_bank_bits(lib, pages)

    print(f"\nDetected bank bits: {bank_bits}")
    if bank_bits:
        masks = [1 << b for b in bank_bits]
        print(f"XOR masks: {[hex(m) for m in masks]}")
        print("\nUpdate BANK_MASKS_INTEL in rowhammer.py with these values")
    else:
        print("No bank bits detected — timing may be too noisy or ASLR active")

    buf.close()


if __name__ == "__main__":
    main()
