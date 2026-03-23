"""Tests for rowhammer.lib module."""

import ctypes
from unittest.mock import MagicMock, patch
import pytest
from pathlib import Path

from rowhammer.lib import find_hammer_core, load_lib, LibWrapper


class TestFindHammerCore:
    def test_finds_in_parent(self, tmp_path):
        so_file = tmp_path / "hammer_core.so"
        so_file.write_bytes(b"")
        with patch('rowhammer.lib.Path') as mock_path:
            mock_path.return_value = so_file
            result = find_hammer_core()
            assert "hammer_core.so" in str(result)


class TestLoadLib:
    def test_load_nonexistent_raises(self):
        with patch('rowhammer.lib.find_hammer_core') as mock_find:
            mock_find.return_value = Path("/nonexistent/hammer_core.so")
            with pytest.raises(FileNotFoundError):
                load_lib()


class TestLibWrapper:
    def test_measure_pair_median(self):
        mock_lib = MagicMock()
        mock_lib.measure_pair_median.return_value = 400
        wrapper = LibWrapper(mock_lib)
        result = wrapper.measure_pair_median(0x1000, 0x2000, 100)
        assert result == 400
        mock_lib.measure_pair_median.assert_called_once()

    def test_hammer_pair(self):
        mock_lib = MagicMock()
        mock_lib.hammer_pair.return_value = 1_000_000_000
        wrapper = LibWrapper(mock_lib)
        result = wrapper.hammer_pair(0x1000, 0x2000, 1_000_000)
        assert result == 1_000_000_000

    def test_hammer_single(self):
        mock_lib = MagicMock()
        mock_lib.hammer_single.return_value = 1_000_000_000
        wrapper = LibWrapper(mock_lib)
        result = wrapper.hammer_single(0x1000, 1_000_000)
        assert result == 1_000_000_000

    def test_hammer_many(self):
        mock_lib = MagicMock()
        mock_lib.hammer_many.return_value = 2_000_000_000
        wrapper = LibWrapper(mock_lib)
        addrs = [0x1000, 0x2000, 0x3000]
        result = wrapper.hammer_many(addrs, 1_000_000)
        assert result == 2_000_000_000

    def test_scan_flips(self):
        mock_lib = MagicMock()
        mock_lib.scan_flips.return_value = 2
        wrapper = LibWrapper(mock_lib)
        result = wrapper.scan_flips(0x1000, 4096, 0x00, max_flips=10)
        assert len(result) == 2