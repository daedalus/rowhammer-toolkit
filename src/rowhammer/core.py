"""Rowhammer core functionality."""

import argparse
import ctypes
import mmap
import random
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from rowhammer.lib import load_lib


R = "\033[91m"
G = "\033[92m"
Y = "\033[93m"
B = "\033[94m"
W = "\033[1m"
X = "\033[0m"


def info(m: str) -> None:
    print(f"{B}[*]{X} {m}")


def ok(m: str) -> None:
    print(f"{G}[+]{X} {m}")


def warn(m: str) -> None:
    print(f"{Y}[!]{X} {m}")


def err(m: str) -> None:
    print(f"{R}[-]{X} {m}")


def flip(m: str) -> None:
    print(f"{W}{R}[FLIP]{X} {m}")


PAGE = 4096

PATTERNS = {"zeros": 0x00, "ones": 0xFF, "alt": 0x55, "altinv": 0xAA}


def alloc_buffer(size_mb: int):
    """Allocate anonymous mmap. Try huge pages first (often allowed without root)."""
    size = size_mb * 1024 * 1024
    flags = mmap.MAP_ANONYMOUS | mmap.MAP_PRIVATE
    for try_huge in (True, False):
        try:
            f = flags | 0x40000 if try_huge else flags
            buf = mmap.mmap(-1, size, f)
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


def calibrate_threshold(lib, addrs: list[int], samples: int = 100) -> int:
    """Sample 200 random pairs. Expect a bimodal distribution."""
    info("Calibrating conflict threshold...")
    random.shuffle(addrs)
    probe = addrs[:min(80, len(addrs))]

    latencies = []
    for i in range(0, len(probe) - 1, 2):
        t = lib.measure_pair_median(
            ctypes.c_void_p(probe[i]),
            ctypes.c_void_p(probe[i + 1]),
            ctypes.c_uint32(samples),
        )
        latencies.append(t)

    if not latencies:
        warn("No latencies collected; using default threshold 400")
        return 400

    latencies.sort()
    n = len(latencies)
    lo_mean = sum(latencies[:n // 2]) / (n // 2)
    hi_mean = sum(latencies[n // 2:]) / (n - n // 2)
    threshold = int((lo_mean + hi_mean) / 2)

    if threshold < 200:
        warn(f"Calibration produced low threshold ({threshold}), using minimum 200")
        threshold = 200
    elif threshold > 2000:
        warn(f"Calibration produced high threshold ({threshold}), capping at 2000")
        threshold = 2000

    ok(f"Calibration: low={lo_mean:.0f} cycles  high={hi_mean:.0f} cycles  "
       f"threshold={threshold} cycles")
    return threshold


@dataclass
class ConflictGraph:
    """Adjacency list: addr → set of addrs in same DRAM bank."""
    edges: dict = field(default_factory=lambda: defaultdict(set))

    def add(self, a: int, b: int) -> None:
        self.edges[a].add(b)
        self.edges[b].add(a)

    def neighbours(self, a: int) -> set:
        return self.edges.get(a, set())


def build_conflict_graph(lib, addrs: list[int], threshold: int,
                          samples: int = 100, verbose: bool = False) -> ConflictGraph:
    """Probe O(n²/2) pairs. Mark pairs above threshold as same-bank conflicts."""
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

            if checked % 500 == 0:
                elapsed = time.monotonic() - t_start
                pct = checked / total * 100
                eta = (elapsed / checked) * (total - checked) if checked else 0
                print(f"  {pct:5.1f}%  {conflicts} conflicts  ETA {eta:.0f}s    ",
                      end='\r', flush=True)

    print()
    ok(f"Graph complete: {conflicts} conflict pairs found")
    return g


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
    """From the conflict graph, pick pairs with maximum conflict latency."""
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
                f"({self.bits_flipped} bit{'s' if self.bits_flipped > 1 else ''})")


def scan(lib, ptr: int, size: int, expected: int,
         max_flips: int = 4096) -> list[BitFlip]:
    off_arr = (ctypes.c_uint64 * max_flips)()
    val_arr = (ctypes.c_uint8 * max_flips)()
    count = lib.scan_flips(
        ctypes.c_void_p(ptr), ctypes.c_uint64(size),
        ctypes.c_uint8(expected),
        off_arr, val_arr, ctypes.c_uint64(max_flips),
    )
    return [
        BitFlip(int(off_arr[i]), ptr + int(off_arr[i]), expected, int(val_arr[i]))
        for i in range(count)
    ]


def parse_args():
    p = argparse.ArgumentParser(description="Rootless rowhammer — DRAMA bank targeting")
    p.add_argument("--size", type=int, default=256, help="buffer MB (default 256)")
    p.add_argument("--probe", type=int, default=512, help="pages to probe (default 512)")
    p.add_argument("--samples", type=int, default=100, help="timing samples/pair (default 100)")
    p.add_argument("--threshold", type=int, default=0, help="conflict cycles (0=auto)")
    p.add_argument("--iters", type=int, default=2_000_000, help="hammer iters (default 2M)")
    p.add_argument("--pairs", type=int, default=8, help="max pairs to hammer (default 8)")
    p.add_argument("--pattern", choices=list(PATTERNS), default="zeros")
    p.add_argument("--mode", choices=["double", "single", "many"], default="double")
    p.add_argument("--aggressors", type=int, default=4, help="num aggressors for many mode (default 4)")
    p.add_argument("--calibrate", action="store_true", help="calibrate only, then exit")
    p.add_argument("--verbose", action="store_true")
    return p.parse_args()


def main():
    args = parse_args()

    print(f"\n{W}{'━' * 58}{X}")
    print(f"{W}  Rowhammer — rootless, DRAMA bank targeting{X}")
    print(f"{W}{'━' * 58}{X}\n")

    lib = load_lib()
    ok("hammer_core.so loaded")

    buf, size = alloc_buffer(args.size)
    ptr = buf_ptr(buf)
    info(f"Buffer: 0x{ptr:016x} – 0x{ptr+size:016x}")

    all_pages = page_addrs(ptr, size, stride=PAGE)
    num_pages = len(all_pages)
    if args.probe > num_pages:
        warn(f"--probe ({args.probe}) > available pages ({num_pages}), clamping")
        args.probe = num_pages
    if args.probe < 2:
        err("--probe must be at least 2")
        sys.exit(1)
    stride2 = max(1, num_pages // args.probe)
    probe_pages = all_pages[::stride2][:args.probe]
    info(f"Probe set: {len(probe_pages)} pages (every ~{stride2 * PAGE // 1024}KB)")

    threshold = args.threshold or calibrate_threshold(lib, probe_pages, args.samples)

    if args.calibrate:
        ok(f"Calibration complete. Use --threshold {threshold}")
        buf.close()
        return

    g = build_conflict_graph(lib, probe_pages, threshold,
                             samples=args.samples, verbose=args.verbose)

    if not g.edges:
        warn("No bank conflicts detected.")
        warn("Try: --threshold lower, --probe more pages, or --samples more")
        warn("Falling back to random pair selection.")
        mid = len(probe_pages) // 2
        pairs = [AggressorPair(probe_pages[i], probe_pages[i + mid], 0)
                 for i in range(min(args.pairs, mid))]
    else:
        info("Selecting best aggressor pairs...")
        pairs = select_aggressor_pairs(g, lib, max_pairs=args.pairs)
        ok(f"Selected {len(pairs)} aggressor pair(s):")
        for i, p in enumerate(pairs):
            print(f"  [{i}] {p}")

    expected = fill(buf, size, args.pattern)
    ok(f"Buffer filled: pattern='{args.pattern}' byte=0x{expected:02x}")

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
        else:
            addrs = [pair.addr_a, pair.addr_b]
            if args.aggressors > 2 and i + args.aggressors <= len(pairs) * 2:
                extra_pairs = pairs[(i + 1):(i + args.aggressors - 1)]
                for p in extra_pairs:
                    addrs.append(p.addr_a)
            arr = (ctypes.c_void_p * len(addrs))(*addrs)
            ns = lib.hammer_many(arr, ctypes.c_uint32(len(addrs)), ctypes.c_uint64(args.iters))

        total_ns += ns
        rate = args.iters / (ns / 1e9)
        ok(f"    done in {ns/1e6:.1f} ms  ({rate:,.0f} accesses/s)")

    info("Scanning for bit flips...")
    flips = scan(lib, ptr, size, expected)

    print()
    print(f"{W}{'═' * 58}{X}")
    print(f"{W}  Results{X}")
    print(f"{'─' * 58}")
    print(f"  Pairs hammered : {len(pairs)}")
    print(f"  Total iters    : {len(pairs) * args.iters:,}")
    print(f"  Total time     : {total_ns/1e6:.1f} ms")
    print(f"  Throughput     : {len(pairs)*args.iters/(total_ns/1e9):,.0f} accesses/s")
    print(f"  Bit flips      : {len(flips)}")
    print(f"{'─' * 58}")
    if flips:
        for bf in flips:
            flip(str(bf))
    else:
        ok("No bit flips detected.")
        print("  → Try: --iters 5000000, --size 512, --probe 1024")
        print("  → Or lower --threshold if conflict graph was empty")
    print(f"{W}{'═' * 58}{X}\n")

    buf.close()


if __name__ == "__main__":
    main()