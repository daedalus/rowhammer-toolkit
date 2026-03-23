"""Pytest fixtures and configuration."""

import ctypes
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def mock_lib():
    """Mock hammer_core library with timing functions."""
    lib = MagicMock()
    lib.measure_pair_median.return_value = 300
    lib.hammer_pair.return_value = 1_000_000_000
    lib.hammer_single.return_value = 1_000_000_000
    lib.hammer_many.return_value = 1_000_000_000
    lib.scan_flips.return_value = 0
    return lib


@pytest.fixture
def mock_lib_fast():
    """Mock library with fast (different bank) timing."""
    lib = MagicMock()
    lib.measure_pair_median.return_value = 200
    return lib


@pytest.fixture
def mock_lib_slow():
    """Mock library with slow (same bank) timing."""
    lib = MagicMock()
    lib.measure_pair_median.return_value = 500
    return lib


@pytest.fixture
def sample_addresses():
    """Generate sample page addresses for testing."""
    base = 0x7f0000000000
    return [base + (i * 4096) for i in range(512)]


@pytest.fixture
def mock_buffer():
    """Mock mmap buffer."""
    buf = MagicMock()
    buf.write = MagicMock()
    buf.seek = MagicMock()
    return buf


@pytest.fixture
def mock_c_void_p():
    """Return a ctypes void_p for testing."""
    return ctypes.c_void_p