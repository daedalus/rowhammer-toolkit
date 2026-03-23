"""Tests for CLI argument parsing."""

import pytest
from unittest.mock import patch, MagicMock
import sys

from rowhammer.core import parse_args


class TestParseArgs:
    def test_defaults(self):
        with patch('sys.argv', ['rowhammer']):
            args = parse_args()
            assert args.size == 256
            assert args.probe == 512
            assert args.samples == 100
            assert args.threshold == 0
            assert args.iters == 2_000_000
            assert args.pairs == 8
            assert args.pattern == "zeros"
            assert args.mode == "double"
            assert args.aggressors == 4
            assert args.calibrate is False
            assert args.verbose is False

    def test_custom_size(self):
        with patch('sys.argv', ['rowhammer', '--size', '512']):
            args = parse_args()
            assert args.size == 512

    def test_custom_probe(self):
        with patch('sys.argv', ['rowhammer', '--probe', '1024']):
            args = parse_args()
            assert args.probe == 1024

    def test_custom_samples(self):
        with patch('sys.argv', ['rowhammer', '--samples', '200']):
            args = parse_args()
            assert args.samples == 200

    def test_custom_threshold(self):
        with patch('sys.argv', ['rowhammer', '--threshold', '400']):
            args = parse_args()
            assert args.threshold == 400

    def test_custom_iters(self):
        with patch('sys.argv', ['rowhammer', '--iters', '5000000']):
            args = parse_args()
            assert args.iters == 5_000_000

    def test_custom_pairs(self):
        with patch('sys.argv', ['rowhammer', '--pairs', '16']):
            args = parse_args()
            assert args.pairs == 16

    def test_pattern_choices(self):
        for pattern in ['zeros', 'ones', 'alt', 'altinv']:
            with patch('sys.argv', ['rowhammer', '--pattern', pattern]):
                args = parse_args()
                assert args.pattern == pattern

    def test_mode_choices(self):
        for mode in ['double', 'single', 'many']:
            with patch('sys.argv', ['rowhammer', '--mode', mode]):
                args = parse_args()
                assert args.mode == mode

    def test_custom_aggressors(self):
        with patch('sys.argv', ['rowhammer', '--aggressors', '8']):
            args = parse_args()
            assert args.aggressors == 8

    def test_calibrate_flag(self):
        with patch('sys.argv', ['rowhammer', '--calibrate']):
            args = parse_args()
            assert args.calibrate is True

    def test_verbose_flag(self):
        with patch('sys.argv', ['rowhammer', '--verbose']):
            args = parse_args()
            assert args.verbose is True

    def test_all_args_together(self):
        with patch('sys.argv', [
            'rowhammer',
            '--size', '512',
            '--probe', '1024',
            '--samples', '200',
            '--threshold', '350',
            '--iters', '3000000',
            '--pairs', '16',
            '--pattern', 'ones',
            '--mode', 'many',
            '--aggressors', '6',
            '--calibrate',
            '--verbose'
        ]):
            args = parse_args()
            assert args.size == 512
            assert args.probe == 1024
            assert args.samples == 200
            assert args.threshold == 350
            assert args.iters == 3_000_000
            assert args.pairs == 16
            assert args.pattern == "ones"
            assert args.mode == "many"
            assert args.aggressors == 6
            assert args.calibrate is True
            assert args.verbose is True


class TestInvalidArgs:
    def test_invalid_pattern(self):
        with patch('sys.argv', ['rowhammer', '--pattern', 'invalid']):
            with pytest.raises(SystemExit):
                parse_args()

    def test_invalid_mode(self):
        with patch('sys.argv', ['rowhammer', '--mode', 'invalid']):
            with pytest.raises(SystemExit):
                parse_args()