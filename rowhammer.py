#!/usr/bin/env python3
"""
rowhammer.py — rootless rowhammer research tool
================================================

Requires NO root. Bank targeting via DRAMA timing side-channel:
  - Allocate large buffer (mmap)
  - Measure access latency for candidate address pairs after clflush
  - Same DRAM bank → row activation conflict → ~2x higher latency
  - Build conflict graph → extract bank-conflict cliques → aggressors

Python layer : buffer allocation, DRAMA graph, aggressor selection, flip scan
C layer (.so): clflush, rdtsc, hammer loop (timing too tight for pure Python)

Usage:
  python3 rowhammer.py [options]

Options:
  --size MB      buffer size (default 256)
  --samples N    timing samples per pair in DRAMA phase (default 100)
  --threshold C  conflict threshold in cycles (default 400; auto-calibrate)
  --probe N      number of pages to probe for conflicts (default 512)
  --iters N      hammer iterations per pair (default 2_000_000)
  --pattern      zeros | ones | alt | altinv
  --mode         double | single | many
  --pairs N      max aggressor pairs to hammer (default 8)
  --calibrate    run threshold calibration only, then exit
  --verbose
"""

import argparse
import ctypes
import mmap
import os
import random
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# ── Colours ──────────────────────────────────────────────────────────────────
R="\033[91m"; G="\033[92m"; Y="\033[93m"; B="\033[94m"; W="\033[1m"; X="\033[0m"
def info(m): print(f"{B}[*]{X} {m}")
def ok(m):   print(f"{G}[+]{X} {m}")
def warn(m): print(f"{Y}[!]{X} {m}")
def err(m):  print(f"{R}[-]{X} {m}")
def flip(m): print(f"{W}{R}[FLIP]{X} {m}")

# ── Load hammer_core.so ───────────────────────────────────────────────────────

def load_lib() -> ctypes.CDLL:
    so = Path(__file__).parent / "hammer_core.so"
    if not so.exists():
        err(f"hammer_core.so not found — build with:")
        err("  gcc -O2 -shared -fPIC -o hammer_core.so hammer_core.c")
        sys.exit(1)
    lib = ctypes.CDLL(str(so))

    lib.time_access_cycles.restype  = ctypes.c_uint64
    lib.time_access_cycles.argtypes = [ctypes.c_void_p]

    lib.time_pair_cycles.restype  = ctypes.c_uint64
    lib.time_pair_cycles.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

    lib.measure_pair_median.restype  = ctypes.c_uint64
    lib.measure_pair_median.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]

    lib.hammer_pair.restype  = ctypes.c_uint64
    lib.hammer_pair.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64]

    lib.hammer_single.restype  = ctypes.c_uint64
    lib.hammer_single.argtypes = [ctypes.c_void_p, ctypes.c_uint64]

    lib.hammer_many.restype  = ctypes.c_uint64
    lib.hammer_many.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint64]

    lib.scan_flips.restype  = ctypes.c_uint64
    lib.scan_flips.argtypes = [
        ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint8,
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint64,
    ]
    return lib

# ── Buffer allocation ─────────────────────────────────────────────────────────

PAGE = 4096

def alloc_buffer(size_mb: int):
    """Allocate anonymous mmap. Try huge pages first (often allowed without root)."""
    size = size_mb * 1024 * 1024
    flags = mmap.MAP_ANONYMOUS | mmap.MAP_PRIVATE
    for try_huge in (True, False):
        try:
            f = flags | 0x40000 if try_huge else flags   # 0x40000 = MAP_HUGETLB
            buf = mmap.mmap(-1, size, f)
            # fault in all pages
            buf.write(b'\x00' * size)
            buf.seek(0)
            tag = "huge pages" if try_huge else "regular pages"
            ok(f"Allocated {size_mb} MB ({tag})")
            return buf, size
        except (OSError, mmap.error):
            if try_huge:
                warn("Huge pages unavailable, falling back to 4K pages")

    err("mmap allocation failed")
    sys.exit(1)

def buf_ptr(buf) -> int:
    return ctypes.addressof(ctypes.c_char.from_buffer(buf))

def page_addrs(ptr: int, size: int, stride: int = PAGE) -> list[int]:
    return [ptr + off for off in range(0, size, stride)]

# ── Threshold auto-calibration ────────────────────────────────────────────────

def calibrate_threshold(lib, addrs: list[int], samples: int = 100) -> int:
    """
    Sample 200 random pairs. Expect a bimodal distribution:
      low  cluster → different banks (parallel DRAM access)
      high cluster → same bank (row activation conflict)
    Threshold = midpoint of the two cluster means.
    """
    info("Calibrating conflict threshold...")
    random.shuffle(addrs)
    probe = addrs[:min(80, len(addrs))]

    latencies = []
    for i in range(0, len(probe) - 1, 2):
        t = lib.measure_pair_median(
            ctypes.c_void_p(probe[i]),
            ctypes.c_void_p(probe[i+1]),
            ctypes.c_uint32(samples),
        )
        latencies.append(t)

    if not latencies:
        warn("No latencies collected; using default threshold 400")
        return 400

    latencies.sort()
    n = len(latencies)
    lo_mean = sum(latencies[:n//2]) / (n//2)
    hi_mean = sum(latencies[n//2:]) / (n - n//2)
    threshold = int((lo_mean + hi_mean) / 2)

    ok(f"Calibration: low={lo_mean:.0f} cycles  high={hi_mean:.0f} cycles  "
       f"threshold={threshold} cycles")
    return threshold

# ── DRAMA conflict graph ──────────────────────────────────────────────────────

@dataclass
class ConflictGraph:
    """Adjacency list: addr → set of addrs in same DRAM bank."""
    edges: dict = field(default_factory=lambda: defaultdict(set))

    def add(self, a: int, b: int):
        self.edges[a].add(b)
        self.edges[b].add(a)

    def neighbours(self, a: int) -> set:
        return self.edges.get(a, set())

    def cliques_of_size(self, k: int) -> list[list[int]]:
        """Find groups of k mutually conflicting addresses (same bank)."""
        results = []
        visited = set()
        for node, nbrs in self.edges.items():
            if node in visited:
                continue
            group = [node] + [n for n in nbrs if all(n in self.edges[m] for m in [node])]
            if len(group) >= k:
                results.append(group[:k])
                visited.update(group[:k])
        return results


def build_conflict_graph(lib, addrs: list[int], threshold: int,
                          samples: int = 100, verbose: bool = False) -> ConflictGraph:
    """
    Probe O(n²/2) pairs. Mark pairs above threshold as same-bank conflicts.
    For n=512 pages this is ~130k pairs — do it fast in C (measure_pair_median).
    """
    g = ConflictGraph()
    n = len(addrs)
    total = n * (n - 1) // 2
    info(f"Building conflict graph: {n} pages → {total:,} pairs "
         f"(threshold={threshold} cycles)...")

    conflicts = 0
    checked = 0
    t_start = time.monotonic()

    for i in range(n):
        for j in range(i + 1, n):
            t = lib.measure_pair_median(
                ctypes.c_void_p(addrs[i]),
                ctypes.c_void_p(addrs[j]),
                ctypes.c_uint32(samples),
            )
            if t >= threshold:
                g.add(addrs[i], addrs[j])
                conflicts += 1
                if verbose:
                    print(f"  conflict: 0x{addrs[i]:x} ↔ 0x{addrs[j]:x} ({t} cycles)")
            checked += 1

            # Progress every 5s
            if checked % 500 == 0:
                elapsed = time.monotonic() - t_start
                pct = checked / total * 100
                eta = (elapsed / checked) * (total - checked) if checked else 0
                print(f"  {pct:5.1f}%  {conflicts} conflicts  ETA {eta:.0f}s    ",
                      end='\r', flush=True)

    print()
    ok(f"Graph complete: {conflicts} conflict pairs found")
    return g

# ── Aggressor selection ───────────────────────────────────────────────────────

@dataclass
class AggressorPair:
    addr_a: int
    addr_b: int
    conflict_cycles: int = 0

    def __str__(self):
        return (f"A=0x{self.addr_a:016x} "
                f"B=0x{self.addr_b:016x} "
                f"({self.conflict_cycles} cycles)")


def select_aggressor_pairs(g: ConflictGraph, lib,
                            samples: int = 50,
                            max_pairs: int = 8) -> list[AggressorPair]:
    """
    From the conflict graph, pick pairs with maximum conflict latency.
    Highest latency = most row activations = best flip candidates.
    Higher latency pairs tend to be in opposite DRAM banks straddling a victim row.
    """
    candidates = []
    seen = set()
    for a, nbrs in g.edges.items():
        for b in nbrs:
            key = (min(a, b), max(a, b))
            if key in seen:
                continue
            seen.add(key)
            t = lib.measure_pair_median(
                ctypes.c_void_p(a), ctypes.c_void_p(b), ctypes.c_uint32(samples)
            )
            candidates.append(AggressorPair(a, b, t))

    candidates.sort(key=lambda p: p.conflict_cycles, reverse=True)
    return candidates[:max_pairs]

# ── Pattern fill ──────────────────────────────────────────────────────────────

PATTERNS = {"zeros": 0x00, "ones": 0xFF, "alt": 0x55, "altinv": 0xAA}

def fill(buf, size: int, pattern: str) -> int:
    byte_val = PATTERNS[pattern]
    buf.seek(0)
    chunk = bytes([byte_val]) * 65536
    written = 0
    while written < size:
        buf.write(chunk[:size - written])
        written += min(65536, size - written)
    buf.seek(0)
    return byte_val

# ── Flip detection ────────────────────────────────────────────────────────────

@dataclass
class BitFlip:
    offset: int
    virt: int
    expected: int
    got: int

    @property
    def bits_flipped(self):
        return bin(self.expected ^ self.got).count('1')

    def __str__(self):
        return (f"offset=0x{self.offset:08x}  virt=0x{self.virt:016x}  "
                f"0x{self.expected:02x}→0x{self.got:02x}  "
                f"({self.bits_flipped} bit{'s' if self.bits_flipped>1 else ''})")


def scan(lib, ptr: int, size: int, expected: int,
         max_flips: int = 4096) -> list[BitFlip]:
    off_arr = (ctypes.c_uint64 * max_flips)()
    val_arr = (ctypes.c_uint8  * max_flips)()
    count = lib.scan_flips(
        ctypes.c_void_p(ptr), ctypes.c_uint64(size),
        ctypes.c_uint8(expected),
        off_arr, val_arr, ctypes.c_uint64(max_flips),
    )
    return [
        BitFlip(int(off_arr[i]), ptr + int(off_arr[i]), expected, int(val_arr[i]))
        for i in range(count)
    ]

# ── Main ──────────────────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(description="Rootless rowhammer — DRAMA bank targeting")
    p.add_argument("--size",      type=int, default=256,   help="buffer MB (default 256)")
    p.add_argument("--probe",     type=int, default=512,   help="pages to probe (default 512)")
    p.add_argument("--samples",   type=int, default=100,   help="timing samples/pair (default 100)")
    p.add_argument("--threshold", type=int, default=0,     help="conflict cycles (0=auto)")
    p.add_argument("--iters",     type=int, default=2_000_000, help="hammer iters (default 2M)")
    p.add_argument("--pairs",     type=int, default=8,     help="max pairs to hammer (default 8)")
    p.add_argument("--pattern",   choices=list(PATTERNS),  default="zeros")
    p.add_argument("--mode",      choices=["double","single","many"], default="double")
    p.add_argument("--calibrate", action="store_true",     help="calibrate only, then exit")
    p.add_argument("--verbose",   action="store_true")
    return p.parse_args()


def main():
    args = parse_args()

    print(f"\n{W}{'━'*58}{X}")
    print(f"{W}  Rowhammer — rootless, DRAMA bank targeting{X}")
    print(f"{W}{'━'*58}{X}\n")

    lib = load_lib()
    ok("hammer_core.so loaded")

    # ── Allocate ──
    buf, size = alloc_buffer(args.size)
    ptr = buf_ptr(buf)
    info(f"Buffer: 0x{ptr:016x} – 0x{ptr+size:016x}")

    # ── Grab probe pages (spread across buffer) ──
    all_pages = page_addrs(ptr, size, stride=PAGE)
    stride2   = max(1, len(all_pages) // args.probe)
    probe_pages = all_pages[::stride2][:args.probe]
    info(f"Probe set: {len(probe_pages)} pages (every {stride2 * PAGE // 1024}KB)")

    # ── Threshold ──
    threshold = args.threshold or calibrate_threshold(lib, probe_pages, args.samples)

    if args.calibrate:
        ok(f"Calibration complete. Use --threshold {threshold}")
        buf.close()
        return

    # ── DRAMA conflict graph ──
    g = build_conflict_graph(lib, probe_pages, threshold,
                             samples=args.samples, verbose=args.verbose)

    if not g.edges:
        warn("No bank conflicts detected.")
        warn("Try: --threshold lower, --probe more pages, or --samples more")
        warn("Falling back to random pair selection.")
        # random fallback: just pick pairs far apart in virtual space
        mid = len(probe_pages) // 2
        pairs = [AggressorPair(probe_pages[i], probe_pages[i + mid], 0)
                 for i in range(min(args.pairs, mid))]
    else:
        info("Selecting best aggressor pairs...")
        pairs = select_aggressor_pairs(g, lib, max_pairs=args.pairs)
        ok(f"Selected {len(pairs)} aggressor pair(s):")
        for i, p in enumerate(pairs):
            print(f"  [{i}] {p}")

    # ── Fill buffer ──
    expected = fill(buf, size, args.pattern)
    ok(f"Buffer filled: pattern='{args.pattern}' byte=0x{expected:02x}")

    # ── Hammer ──
    print()
    info(f"Hammering {len(pairs)} pair(s) × {args.iters:,} iters each...")
    total_ns = 0

    for i, pair in enumerate(pairs):
        info(f"  Pair {i+1}/{len(pairs)}: {pair}")

        if args.mode == "double":
            ns = lib.hammer_pair(
                ctypes.c_void_p(pair.addr_a),
                ctypes.c_void_p(pair.addr_b),
                ctypes.c_uint64(args.iters),
            )
        elif args.mode == "single":
            ns = lib.hammer_single(
                ctypes.c_void_p(pair.addr_a),
                ctypes.c_uint64(args.iters),
            )
        else:  # many
            arr = (ctypes.c_void_p * 2)(pair.addr_a, pair.addr_b)
            ns = lib.hammer_many(arr, ctypes.c_uint32(2), ctypes.c_uint64(args.iters))

        total_ns += ns
        rate = args.iters / (ns / 1e9)
        ok(f"    done in {ns/1e6:.1f} ms  ({rate:,.0f} accesses/s)")

    # ── Scan ──
    info("Scanning for bit flips...")
    flips = scan(lib, ptr, size, expected)

    # ── Report ──
    print()
    print(f"{W}{'═'*58}{X}")
    print(f"{W}  Results{X}")
    print(f"{'─'*58}")
    print(f"  Pairs hammered : {len(pairs)}")
    print(f"  Total iters    : {len(pairs) * args.iters:,}")
    print(f"  Total time     : {total_ns/1e6:.1f} ms")
    print(f"  Throughput     : {len(pairs)*args.iters/(total_ns/1e9):,.0f} accesses/s")
    print(f"  Bit flips      : {len(flips)}")
    print(f"{'─'*58}")
    if flips:
        for bf in flips:
            flip(str(bf))
    else:
        ok("No bit flips detected.")
        print("  → Try: --iters 5000000, --size 512, --probe 1024")
        print("  → Or lower --threshold if conflict graph was empty")
    print(f"{W}{'═'*58}{X}\n")

    buf.close()


if __name__ == "__main__":
    main()
