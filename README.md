# Rowhammer — rootless, DRAMA bank targeting

No root required. Bank detection via timing side-channel.

## Build

```bash
gcc -O2 -shared -fPIC -o hammer_core.so hammer_core.c
```

## Run

```bash
# Auto-calibrate threshold, probe 512 pages, hammer 2M iters
python3 rowhammer.py

# Just calibrate (find your threshold), then exit
python3 rowhammer.py --calibrate

# Aggressive: 512MB buffer, 1024 probe pages, 5M iters
python3 rowhammer.py --size 512 --probe 1024 --iters 5000000

# All-ones pattern (look for 0-bit flips)
python3 rowhammer.py --pattern ones --iters 3000000

# Manual threshold (skip calibration)
python3 rowhammer.py --threshold 380
```

## How it works (no root)

### DRAMA timing oracle
Two addresses in the **same DRAM bank** cause a row activation conflict
when accessed back-to-back after clflush. This is measurable:

```
same bank  → ~400-600 cycles  (conflict; serialised row access)
diff bank  → ~150-250 cycles  (parallel; no conflict)
```

`hammer_core.c` uses `rdtsc` (cycle counter, no syscall) for sub-ns
precision timing that Python cannot achieve.

### Conflict graph
Probe N random pages, measure all O(N²/2) pairs. Pairs above the
conflict threshold go into an adjacency graph — each connected component
is a set of addresses mapping to the same DRAM bank.

### Aggressor selection
Pick pairs with the **highest conflict latency** — these tend to straddle
a victim row. Hammer them with `clflush` + `mfence` in a tight C loop.

### Flip detection
After hammering, scan the buffer byte-by-byte for any deviation from the
fill pattern. Report virtual address and which bits changed.

## Architecture

```
Python layer
├── mmap buffer allocation (huge pages if available)
├── DRAMA conflict graph (O(N²) pair timing)
├── Threshold auto-calibration
├── Aggressor pair selection (highest-latency pairs)
└── Flip scanner + reporting

C layer (hammer_core.so)
├── clflush + mfence + lfence
├── rdtsc cycle-accurate timer
├── measure_pair_median()  ← core DRAMA primitive
├── hammer_pair()          ← double-sided loop
├── hammer_single()        ← single-sided loop
├── hammer_many()          ← N-sided loop
└── scan_flips()           ← byte-level deviation scan
```

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `--size` | 256 | Buffer MB |
| `--probe` | 512 | Pages to probe for conflicts |
| `--samples` | 100 | Timing samples per pair in DRAMA phase |
| `--threshold` | auto | Conflict threshold in cycles (0 = calibrate) |
| `--iters` | 2,000,000 | Hammer iterations per pair |
| `--pairs` | 8 | Max aggressor pairs to hammer |
| `--pattern` | zeros | `zeros` / `ones` / `alt` (0x55) / `altinv` (0xAA) |
| `--mode` | double | `double` / `single` / `many` |
| `--calibrate` | — | Calibrate threshold only, then exit |
| `--verbose` | — | Print each conflict pair |

## References
- Pessl et al., "DRAMA" (USENIX Security 2016) — timing-based bank detection
- Kim et al., "Flipping Bits in Memory" (ISCA 2014) — original rowhammer
- Frigo et al., "TRRespass" (IEEE S&P 2020) — many-sided attacks
