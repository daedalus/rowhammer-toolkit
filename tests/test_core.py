"""Tests for rowhammer.core module."""

import pytest
from unittest.mock import MagicMock, patch

from rowhammer.core import (
    ConflictGraph,
    AggressorPair,
    BitFlip,
    PATTERNS,
    calibrate_threshold,
    build_conflict_graph,
    select_aggressor_pairs,
    fill,
    scan,
    page_addrs,
)


class TestConflictGraph:
    def test_empty_graph(self):
        g = ConflictGraph()
        assert g.edges == {}
        assert g.neighbours(0x1000) == set()

    def test_add_single_edge(self):
        g = ConflictGraph()
        g.add(0x1000, 0x2000)
        assert 0x2000 in g.neighbours(0x1000)
        assert 0x1000 in g.neighbours(0x2000)

    def test_add_multiple_edges(self):
        g = ConflictGraph()
        g.add(0x1000, 0x2000)
        g.add(0x1000, 0x3000)
        assert g.neighbours(0x1000) == {0x2000, 0x3000}

    def test_add_undirected(self):
        g = ConflictGraph()
        g.add(0x1000, 0x2000)
        assert 0x1000 in g.neighbours(0x2000)
        assert 0x2000 in g.neighbours(0x1000)


class TestAggressorPair:
    def test_str_representation(self):
        pair = AggressorPair(0x7f0000001000, 0x7f0000002000, 500)
        s = str(pair)
        assert "00007f0000001000" in s
        assert "00007f0000002000" in s
        assert "500" in s

    def test_attributes(self):
        pair = AggressorPair(100, 200, 300)
        assert pair.addr_a == 100
        assert pair.addr_b == 200
        assert pair.conflict_cycles == 300


class TestBitFlip:
    def test_str_representation(self):
        bf = BitFlip(offset=0x100, virt=0x7f0000000100, expected=0x00, got=0x01)
        s = str(bf)
        assert "00000100" in s
        assert "00007f0000000100" in s
        assert "0x00" in s
        assert "0x01" in s


class TestPatterns:
    def test_all_patterns_defined(self):
        assert "zeros" in PATTERNS
        assert "ones" in PATTERNS
        assert "alt" in PATTERNS
        assert "altinv" in PATTERNS

    def test_pattern_values(self):
        assert PATTERNS["zeros"] == 0x00
        assert PATTERNS["ones"] == 0xFF
        assert PATTERNS["alt"] == 0x55
        assert PATTERNS["altinv"] == 0xAA


class TestPageAddrs:
    def test_basic_page_generation(self):
        addrs = page_addrs(0x1000, 3 * 4096, stride=4096)
        assert len(addrs) == 3
        assert addrs[0] == 0x1000
        assert addrs[1] == 0x2000
        assert addrs[2] == 0x3000

    def test_custom_stride(self):
        addrs = page_addrs(0x1000, 3 * 8192, stride=8192)
        assert len(addrs) == 3
        assert addrs[0] == 0x1000
        assert addrs[1] == 0x3000
        assert addrs[2] == 0x5000


class TestCalibrateThreshold:
    def test_no_latencies_returns_default(self, mock_lib, sample_addresses):
        empty_probe = []
        result = calibrate_threshold(mock_lib, empty_probe, samples=10)
        assert result == 400

    def test_calibration_bounds_low(self, mock_lib, sample_addresses):
        mock_lib.measure_pair_median.return_value = 100
        with patch('rowhammer.core.random') as mock_random:
            mock_random.shuffle = lambda x: x
            result = calibrate_threshold(mock_lib, sample_addresses[:80], samples=10)
        assert result >= 200

    def test_calibration_bounds_high(self, mock_lib, sample_addresses):
        mock_lib.measure_pair_median.return_value = 5000
        with patch('rowhammer.core.random') as mock_random:
            mock_random.shuffle = lambda x: x
            result = calibrate_threshold(mock_lib, sample_addresses[:80], samples=10)
        assert result <= 2000


class TestBuildConflictGraph:
    def test_empty_graph_below_threshold(self, mock_lib_fast, sample_addresses):
        g = build_conflict_graph(mock_lib_fast, sample_addresses[:10], threshold=300, samples=10)
        assert len(g.edges) == 0

    def test_graph_with_conflicts(self, mock_lib_slow, sample_addresses):
        g = build_conflict_graph(mock_lib_slow, sample_addresses[:10], threshold=300, samples=10)
        assert len(g.edges) > 0


class TestSelectAggressorPairs:
    def test_empty_graph_returns_empty(self, mock_lib):
        g = ConflictGraph()
        pairs = select_aggressor_pairs(g, mock_lib, max_pairs=8)
        assert pairs == []

    def test_select_max_pairs(self, mock_lib, sample_addresses):
        g = ConflictGraph()
        g.add(sample_addresses[0], sample_addresses[1])
        g.add(sample_addresses[1], sample_addresses[2])
        pairs = select_aggressor_pairs(g, mock_lib, max_pairs=2)
        assert len(pairs) <= 2


class TestFill:
    def test_fill_zeros(self, mock_buffer):
        result = fill(mock_buffer, 4096, "zeros")
        assert result == 0x00

    def test_fill_ones(self, mock_buffer):
        result = fill(mock_buffer, 4096, "ones")
        assert result == 0xFF

    def test_fill_alt(self, mock_buffer):
        result = fill(mock_buffer, 4096, "alt")
        assert result == 0x55

    def test_fill_altinv(self, mock_buffer):
        result = fill(mock_buffer, 4096, "altinv")
        assert result == 0xAA


class TestScan:
    def test_scan_no_flips(self, mock_lib):
        mock_lib.scan_flips.return_value = 0
        flips = scan(mock_lib, 0x1000, 4096, 0x00)
        assert flips == []

    def test_scan_with_flips(self, mock_lib):
        mock_lib.scan_flips.return_value = 1
        off_arr = [100]
        val_arr = [1]
        with patch.object(mock_lib, 'scan_flips') as mock_scan:
            mock_scan.return_value = 1
            mock_scan.side_effect = None
            flips = scan(mock_lib, 0x1000, 4096, 0x00)