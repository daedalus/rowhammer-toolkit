#!/usr/bin/env python3
"""
rowhammer.py — Full rowhammer research tool
============================================

Architecture:
  Python layer  → physical address analysis, bank targeting, flip detection
  C layer (.so) → clflush, tight hammer loop, timing oracle

Requires:
  - Linux x86-64
  - Run as root (for /proc/self/pagemap + huge pages)
  - hammer_core.so compiled alongside (gcc -O2 -shared -fPIC)

Usage:
  sudo python3 rowhammer.py [--mode double|single] [--iters N] [--size MB]
                            [--pattern zeros|ones|alt] [--verbose]

Modes:
  double  — double-sided hammer (most effective, needs bank pair)
  single  — single-sided hammer (weaker, no bank info needed)
"""

import argparse
import ctypes
import mmap
import os
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# ── Colour output ────────────────────────────────────────────────────────────

RESET  = "\033[0m"
RED    = "\033[91m"
GRN    = "\033[92m"
YLW    = "\033[93m"
BLU    = "\033[94m"
BOLD   = "\033[1m"

def info(msg):  print(f"{BLU}[*]{RESET} {msg}")
def ok(msg):    print(f"{GRN}[+]{RESET} {msg}")
def warn(msg):  print(f"{YLW}[!]{RESET} {msg}")
def err(msg):   print(f"{RED}[-]{RESET} {msg}")
def flip(msg):  print(f"{BOLD}{RED}[FLIP]{RESET} {msg}")

# ── Load hammer_core.so ──────────────────────────────────────────────────────

def load_hammer_core() -> ctypes.CDLL:
    so_path = Path(__file__).parent / "hammer_core.so"
    if not so_path.exists():
        err(f"hammer_core.so not found at {so_path}")
        err("Build with: gcc -O2 -shared -fPIC -o hammer_core.so hammer_core.c")
        sys.exit(1)
    lib = ctypes.CDLL(str(so_path))

    # double_sided_hammer(a, b, iters) -> uint64_t ns
    lib.double_sided_hammer.restype  = ctypes.c_uint64
    lib.double_sided_hammer.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64
    ]
    # single_sided_hammer(a, iters) -> uint64_t ns
    lib.single_sided_hammer.restype  = ctypes.c_uint64
    lib.single_sided_hammer.argtypes = [ctypes.c_void_p, ctypes.c_uint64]

    # scan_for_flips(base, length, expected, flips_out, max_flips) -> uint64_t count
    lib.scan_for_flips.restype  = ctypes.c_uint64
    lib.scan_for_flips.argtypes = [
        ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint8,
        ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint64
    ]
    # time_access_ns(addr) -> uint64_t
    lib.time_access_ns.restype  = ctypes.c_uint64
    lib.time_access_ns.argtypes = [ctypes.c_void_p]

    return lib


# ── Physical address resolution ──────────────────────────────────────────────

PAGE_SIZE = 4096

def virt_to_phys(vaddr: int) -> Optional[int]:
    """
    Read /proc/self/pagemap to convert virtual → physical address.
    Requires root or appropriate kernel.perf_event_paranoid setting.
    Returns None if page is not present / access denied.
    """
    try:
        with open("/proc/self/pagemap", "rb") as f:
            page_index = vaddr // PAGE_SIZE
            f.seek(page_index * 8)
            entry = f.read(8)
            if len(entry) < 8:
                return None
            val = struct.unpack("<Q", entry)[0]
            if not (val >> 63 & 1):          # page present bit
                return None
            pfn = val & ((1 << 55) - 1)      # bits 0-54
            return (pfn * PAGE_SIZE) + (vaddr % PAGE_SIZE)
    except (PermissionError, FileNotFoundError):
        return None


def get_phys_addresses(buf_ptr: int, size: int, stride: int = PAGE_SIZE):
    """
    Walk mmap'd buffer, resolving physical addresses every `stride` bytes.
    Returns list of (virt, phys) tuples.
    """
    addrs = []
    for offset in range(0, size, stride):
        virt = buf_ptr + offset
        phys = virt_to_phys(virt)
        if phys is not None:
            addrs.append((virt, phys))
    return addrs


# ── DRAM bank geometry ───────────────────────────────────────────────────────
#
# DRAM bank is determined by XOR'ing specific physical address bits.
# The exact function is hardware-dependent. These masks work for many
# common Intel+DDR3/DDR4 configurations (Sandy Bridge / Ivy Bridge era).
#
# References:
#   DRAMA (Pessl et al., USENIX Security 2016)
#   Rowhammer.js (Gruss et al.)

BANK_MASKS_INTEL = [
    0x2040,       # bits 6, 13
    0x44000,      # bits 14, 18
    0x88000,      # bits 15, 19
]

def phys_to_bank(phys: int, masks=None) -> int:
    if masks is None:
        masks = BANK_MASKS_INTEL
    bank = 0
    for i, mask in enumerate(masks):
        bit = bin(phys & mask).count('1') & 1
        bank |= bit << i
    return bank

def same_bank(phys_a: int, phys_b: int, masks=None) -> bool:
    return phys_to_bank(phys_a, masks) == phys_to_bank(phys_b, masks)

def same_row(phys_a: int, phys_b: int, row_bits: int = 13) -> bool:
    """Two addresses are in the same DRAM row if upper bits match."""
    row_mask = ~((1 << row_bits) - 1)
    return (phys_a & row_mask) == (phys_b & row_mask)


# ── Aggressor pair selection ─────────────────────────────────────────────────

@dataclass
class AggressorPair:
    virt_a: int
    virt_b: int
    phys_a: int
    phys_b: int
    bank:   int

    @property
    def row_a(self) -> int:
        return self.phys_a >> 13

    @property
    def row_b(self) -> int:
        return self.phys_b >> 13


def find_aggressor_pairs(phys_addrs: list, max_pairs: int = 10) -> list:
    """
    Find pairs of virtual addresses that map to the same DRAM bank but
    different rows — ideal aggressors for double-sided rowhammer.

    Strategy: group by bank, then pick pairs two rows apart.
    """
    by_bank: dict = {}
    for (virt, phys) in phys_addrs:
        bank = phys_to_bank(phys)
        by_bank.setdefault(bank, []).append((virt, phys))

    pairs = []
    for bank, entries in by_bank.items():
        # sort by row number
        entries.sort(key=lambda x: x[1] >> 13)
        for i in range(len(entries) - 2):
            va, pa = entries[i]
            vb, pb = entries[i + 2]          # two rows away → victim in between
            row_diff = abs((pa >> 13) - (pb >> 13))
            if row_diff == 2:                # exactly 2 rows apart
                pairs.append(AggressorPair(va, vb, pa, pb, bank))
                if len(pairs) >= max_pairs:
                    return pairs
    return pairs


# ── Memory allocation ────────────────────────────────────────────────────────

HUGEPAGE_SIZE = 2 * 1024 * 1024  # 2 MB

def alloc_buffer(size_bytes: int, try_huge: bool = True):
    """
    Allocate an anonymous mmap buffer and lock it to prevent swapping.
    Tries to use huge pages (2MB) for better physical contiguity.
    Returns (mmap_obj, ctypes_ptr).
    """
    flags = mmap.MAP_ANONYMOUS | mmap.MAP_PRIVATE
    if try_huge:
        try:
            MAP_HUGETLB = 0x40000
            buf = mmap.mmap(-1, size_bytes, flags | MAP_HUGETLB)
            ok("Allocated with huge pages (MAP_HUGETLB)")
        except (OSError, mmap.error):
            warn("Huge pages unavailable, falling back to regular pages")
            buf = mmap.mmap(-1, size_bytes, flags)
    else:
        buf = mmap.mmap(-1, size_bytes, flags)

    # Lock pages in RAM (prevent swap-out during hammering)
    try:
        import ctypes as ct
        libc = ct.CDLL("libc.so.6", use_errno=True)
        ptr = ct.c_char_p(ctypes.addressof(ctypes.c_char.from_buffer(buf)))
        ret = libc.mlock(ptr, size_bytes)
        if ret == 0:
            ok("Pages locked in RAM (mlock)")
        else:
            warn(f"mlock failed (errno {ctypes.get_errno()}), pages may swap")
    except Exception as e:
        warn(f"mlock skipped: {e}")

    return buf


def fill_pattern(buf, pattern: str):
    """Fill buffer with known test pattern for flip detection."""
    if pattern == "zeros":
        byte_val = b'\x00'
    elif pattern == "ones":
        byte_val = b'\xff'
    elif pattern == "alt":
        byte_val = b'\x55'   # 0101 0101
    else:
        byte_val = b'\xaa'   # 1010 1010

    buf.seek(0)
    chunk = byte_val * 65536
    written = 0
    size = buf.seek(0, 2); buf.seek(0)
    while written < size:
        buf.write(chunk[: size - written])
        written += len(chunk[: size - written])
    buf.seek(0)
    return ord(byte_val)


# ── Flip detection ───────────────────────────────────────────────────────────

@dataclass
class BitFlip:
    offset: int          # byte offset in buffer
    virt:   int          # virtual address
    phys:   Optional[int]
    expected: int
    got: int

    @property
    def flipped_bits(self) -> int:
        return bin(self.expected ^ self.got).count('1')

    def __str__(self):
        return (
            f"offset=0x{self.offset:08x} "
            f"virt=0x{self.virt:016x} "
            f"phys={'0x{:016x}'.format(self.phys) if self.phys else '???'} "
            f"0x{self.expected:02x}→0x{self.got:02x} "
            f"({self.flipped_bits} bit{'s' if self.flipped_bits>1 else ''})"
        )


def scan_flips(lib, buf, buf_ptr: int, expected_byte: int,
               max_flips: int = 4096) -> list[BitFlip]:
    buf.seek(0)
    size = buf.seek(0, 2); buf.seek(0)

    flip_arr = (ctypes.c_uint64 * (max_flips * 2))()
    count = lib.scan_for_flips(
        ctypes.c_void_p(buf_ptr),
        ctypes.c_uint64(size),
        ctypes.c_uint8(expected_byte),
        flip_arr,
        ctypes.c_uint64(max_flips),
    )

    flips = []
    for i in range(count):
        offset = int(flip_arr[i * 2])
        got    = int(flip_arr[i * 2 + 1])
        virt   = buf_ptr + offset
        phys   = virt_to_phys(virt)
        flips.append(BitFlip(offset, virt, phys, expected_byte, got))
    return flips


# ── Timing oracle: verify cache eviction works ───────────────────────────────

def verify_clflush(lib, buf, buf_ptr: int, samples: int = 20) -> bool:
    """
    Measure access times before/after clflush to confirm cache eviction works.
    Cache hit ~ <10 ns; cache miss (DRAM) ~ 50-300 ns.
    """
    # warm up cache
    offset = PAGE_SIZE * 2
    addr = buf_ptr + offset

    times = [lib.time_access_ns(ctypes.c_void_p(addr)) for _ in range(samples)]
    median_ns = sorted(times)[samples // 2]
    ok(f"clflush oracle: median access latency = {median_ns} ns "
       f"({'DRAM miss ✓' if median_ns > 30 else 'cache hit — clflush may not work'})")
    return median_ns > 30


# ── Main hammer routine ───────────────────────────────────────────────────────

@dataclass
class HammerResult:
    mode:        str
    iterations:  int
    elapsed_ns:  int
    flips:       list = field(default_factory=list)

    @property
    def accesses_per_sec(self) -> float:
        if self.elapsed_ns == 0:
            return 0.0
        return self.iterations / (self.elapsed_ns / 1e9)

    def report(self):
        print()
        print(f"{'═'*60}")
        print(f"  Hammer Report  ({self.mode} mode)")
        print(f"{'═'*60}")
        print(f"  Iterations : {self.iterations:,}")
        print(f"  Elapsed    : {self.elapsed_ns/1e6:.1f} ms")
        print(f"  Throughput : {self.accesses_per_sec:,.0f} accesses/s")
        print(f"  Bit flips  : {len(self.flips)}")
        print(f"{'─'*60}")
        if self.flips:
            for bf in self.flips:
                flip(str(bf))
        else:
            ok("No bit flips detected (try more iterations or larger buffer)")
        print(f"{'═'*60}")
        print()


# ── Entry point ───────────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(description="Rowhammer research tool")
    p.add_argument("--mode",    choices=["double", "single"], default="double")
    p.add_argument("--iters",   type=int, default=1_000_000,
                   help="hammer iterations (default: 1M)")
    p.add_argument("--size",    type=int, default=64,
                   help="buffer size in MB (default: 64)")
    p.add_argument("--pattern", choices=["zeros", "ones", "alt", "altinv"],
                   default="zeros")
    p.add_argument("--pairs",   type=int, default=5,
                   help="max aggressor pairs to test (double mode)")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--no-huge", action="store_true",
                   help="disable huge page allocation")
    return p.parse_args()


def main():
    args = parse_args()

    print(f"\n{BOLD}{'━'*60}{RESET}")
    print(f"{BOLD}  Rowhammer Research Tool — Python+C{RESET}")
    print(f"{BOLD}{'━'*60}{RESET}\n")

    # ── Root check ──
    if os.geteuid() != 0:
        warn("Not running as root — physical address resolution will fail.")
        warn("Physical addresses needed for bank targeting.")
        warn("Continuing with virtual addresses only (single mode forced).")
        args.mode = "single"

    # ── Load .so ──
    lib = load_hammer_core()
    ok("hammer_core.so loaded")

    # ── Allocate buffer ──
    size_bytes = args.size * 1024 * 1024
    info(f"Allocating {args.size} MB buffer...")
    buf = alloc_buffer(size_bytes, try_huge=not args.no_huge)

    # Get a stable ctypes pointer to the mmap'd memory
    buf_ptr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    info(f"Buffer virtual address: 0x{buf_ptr:016x}")

    # ── Fill with test pattern ──
    expected_byte = fill_pattern(buf, args.pattern)
    ok(f"Buffer filled with pattern '{args.pattern}' (byte=0x{expected_byte:02x})")

    # ── Verify clflush works ──
    info("Verifying clflush latency...")
    verify_clflush(lib, buf, buf_ptr)

    # ── Resolve physical addresses ──
    phys_addrs = []
    if os.geteuid() == 0:
        info("Resolving physical addresses via /proc/self/pagemap...")
        phys_addrs = get_phys_addresses(buf_ptr, size_bytes, stride=PAGE_SIZE)
        ok(f"Resolved {len(phys_addrs):,} physical pages")
        if args.verbose:
            for v, p in phys_addrs[:5]:
                bank = phys_to_bank(p)
                print(f"  virt=0x{v:016x} phys=0x{p:016x} bank={bank}")
            if len(phys_addrs) > 5:
                print(f"  ... ({len(phys_addrs)-5} more)")

    # ── Select aggressors ──
    result = HammerResult(mode=args.mode, iterations=args.iters, elapsed_ns=0)

    if args.mode == "double" and phys_addrs:
        info("Finding double-sided aggressor pairs (same bank, rows ±2)...")
        pairs = find_aggressor_pairs(phys_addrs, max_pairs=args.pairs)
        if not pairs:
            warn("No aggressor pairs found — falling back to single mode")
            args.mode = "single"
        else:
            ok(f"Found {len(pairs)} aggressor pair(s)")
            for i, pair in enumerate(pairs):
                print(f"  Pair {i}: bank={pair.bank} "
                      f"row_A={pair.row_a} row_B={pair.row_b} "
                      f"(diff={abs(pair.row_a-pair.row_b)} rows)")

            total_ns = 0
            for i, pair in enumerate(pairs):
                info(f"Hammering pair {i+1}/{len(pairs)} "
                     f"({args.iters:,} iterations)...")
                ns = lib.double_sided_hammer(
                    ctypes.c_void_p(pair.virt_a),
                    ctypes.c_void_p(pair.virt_b),
                    ctypes.c_uint64(args.iters),
                )
                total_ns += ns
                rate = args.iters / (ns / 1e9)
                info(f"  Done in {ns/1e6:.1f} ms — {rate:,.0f} accesses/s")

            result.elapsed_ns = total_ns

    if args.mode == "single":
        # Pick a page near the middle of the buffer
        target_virt = buf_ptr + (size_bytes // 2)
        info(f"Single-sided hammer at 0x{target_virt:016x} "
             f"({args.iters:,} iterations)...")
        ns = lib.single_sided_hammer(
            ctypes.c_void_p(target_virt),
            ctypes.c_uint64(args.iters),
        )
        result.elapsed_ns = ns
        info(f"Done in {ns/1e6:.1f} ms — {args.iters/(ns/1e9):,.0f} accesses/s")

    # ── Scan for flips ──
    info("Scanning buffer for bit flips...")
    flips = scan_flips(lib, buf, buf_ptr, expected_byte)
    result.flips = flips

    # ── Report ──
    result.report()

    # Cleanup
    buf.close()


if __name__ == "__main__":
    main()
