"""C extension loader and wrapper."""

import ctypes
import sys
from pathlib import Path
from typing import Optional


def find_hammer_core() -> Path:
    """Locate hammer_core.so in package or parent directory."""
    candidates = [
        Path(__file__).parent / "hammer_core.so",
        Path(__file__).parent.parent / "hammer_core.so",
        Path(__file__).parent.parent.parent / "hammer_core.so",
    ]
    for p in candidates:
        if p.exists():
            return p
    return candidates[0]


def load_lib() -> ctypes.CDLL:
    """Load hammer_core.so and set up function signatures."""
    so = find_hammer_core()
    if not so.exists():
        raise FileNotFoundError(
            f"hammer_core.so not found at {so}. Build with:\n"
            "  gcc -O2 -shared -fPIC -o hammer_core.so hammer_core.c"
        )
    
    lib = ctypes.CDLL(str(so))
    
    lib.measure_pair_median.restype = ctypes.c_uint64
    lib.measure_pair_median.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    
    lib.hammer_pair.restype = ctypes.c_uint64
    lib.hammer_pair.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64]
    
    lib.hammer_single.restype = ctypes.c_uint64
    lib.hammer_single.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    
    lib.hammer_many.restype = ctypes.c_uint64
    lib.hammer_many.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint64]
    
    lib.scan_flips.restype = ctypes.c_uint64
    lib.scan_flips.argtypes = [
        ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint8,
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint64,
    ]
    return lib


class LibWrapper:
    """Wrapper around hammer_core C library with typed methods."""
    
    def __init__(self, lib: Optional[ctypes.CDLL] = None):
        self._lib = lib or load_lib()
    
    def measure_pair_median(self, a: int, b: int, samples: int) -> int:
        return self._lib.measure_pair_median(
            ctypes.c_void_p(a),
            ctypes.c_void_p(b),
            ctypes.c_uint32(samples),
        )
    
    def hammer_pair(self, a: int, b: int, iterations: int) -> int:
        return self._lib.hammer_pair(
            ctypes.c_void_p(a),
            ctypes.c_void_p(b),
            ctypes.c_uint64(iterations),
        )
    
    def hammer_single(self, a: int, iterations: int) -> int:
        return self._lib.hammer_single(
            ctypes.c_void_p(a),
            ctypes.c_uint64(iterations),
        )
    
    def hammer_many(self, addrs: list[int], iterations: int) -> int:
        arr = (ctypes.c_void_p * len(addrs))(*addrs)
        return self._lib.hammer_many(
            arr,
            ctypes.c_uint32(len(addrs)),
            ctypes.c_uint64(iterations),
        )
    
    def scan_flips(self, ptr: int, size: int, expected: int, max_flips: int = 4096):
        off_arr = (ctypes.c_uint64 * max_flips)()
        val_arr = (ctypes.c_uint8 * max_flips)()
        count = self._lib.scan_flips(
            ctypes.c_void_p(ptr),
            ctypes.c_uint64(size),
            ctypes.c_uint8(expected),
            off_arr,
            val_arr,
            ctypes.c_uint64(max_flips),
        )
        return [
            (int(off_arr[i]), int(val_arr[i]))
            for i in range(count)
        ]