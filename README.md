# Rowhammer Research Toolkit

A complete Python+C rowhammer implementation for security research and
hardware vulnerability analysis.

---

## Architecture

```
rowhammer/
├── hammer_core.c      C shared library — clflush, hammer loop, timing
├── hammer_core.so     Compiled shared library (build first)
├── rowhammer.py       Main tool — physical addr analysis, bank targeting
├── profile_dram.py    DRAMA-style bank geometry profiler
└── README.md
```

### Layer split

```
Python layer
  ├── /proc/self/pagemap  →  virtual → physical address resolution
  ├── Bank XOR function   →  group pages by DRAM bank
  ├── Aggressor selection →  find same-bank pairs two rows apart
  ├── Flip detection      →  scan buffer post-hammer, report offsets
  └── Orchestration       →  CLI, reporting, pattern fill

C layer (hammer_core.so)
  ├── clflush_addr()      →  x86 CLFLUSH instruction
  ├── mfence()            →  memory serialisation
  ├── double_sided_hammer →  tight access+flush loop for two aggressors
  ├── single_sided_hammer →  single-aggressor variant
  ├── scan_for_flips()    →  vectorised byte comparison scan
  └── time_access_ns()    →  CLFLUSH latency oracle
```

---

## Build

```bash
# 1. Compile the C core
gcc -O2 -shared -fPIC -o hammer_core.so hammer_core.c

# 2. (Optional) enable huge pages for better physical contiguity
echo 512 | sudo tee /proc/sys/vm/nr_hugepages
```

---

## Usage

### Main hammer tool

```bash
# Double-sided (requires root for pagemap + bank targeting)
sudo python3 rowhammer.py --mode double --iters 2000000 --size 128

# Single-sided (works without root, less effective)
python3 rowhammer.py --mode single --iters 1000000

# Fill buffer with all-ones, look for 0-bits
sudo python3 rowhammer.py --pattern ones --iters 3000000 --size 256

# All options
python3 rowhammer.py --help
```

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `--mode` | `double` | `double` or `single` sided hammer |
| `--iters` | 1,000,000 | Hammer iterations per pair |
| `--size` | 64 | Buffer size in MB |
| `--pattern` | `zeros` | `zeros`, `ones`, `alt` (0x55), `altinv` (0xAA) |
| `--pairs` | 5 | Max aggressor pairs to test (double mode) |
| `--no-huge` | off | Disable huge page allocation |
| `--verbose` | off | Print resolved physical addresses |

### DRAM bank profiler

```bash
# Fingerprint your DRAM's bank XOR function (DRAMA technique)
sudo python3 profile_dram.py
```

Outputs the bank selection bits for your specific hardware. Update
`BANK_MASKS_INTEL` in `rowhammer.py` with the result for better targeting.

---

## How it works

### 1 · Physical address resolution

`/proc/self/pagemap` maps each virtual page to its physical frame number (PFN).
Multiplying by page size gives the physical byte address. Root access required.

### 2 · Bank targeting

DRAM banks are selected by XOR'ing specific physical address bits (varies by
CPU+memory controller). Pages in the *same bank* cause bank conflicts when
accessed back-to-back — this is the core channel being exploited.

Default masks for Intel Sandy/Ivy Bridge DDR3:

```python
BANK_MASKS_INTEL = [0x2040, 0x44000, 0x88000]
```

Use `profile_dram.py` to derive the correct masks for your system.

### 3 · Double-sided hammering

```
Row N-1  ← aggressor A  (access + clflush, repeat)
Row N    ← victim       (monitored for bit flips)
Row N+1  ← aggressor B  (access + clflush, repeat)
```

Accessing both adjacent rows repeatedly disturbs DRAM cells in the victim row,
potentially flipping bits. The C core does:

```c
for i in 0..iterations:
    read *aggressor_a
    read *aggressor_b
    clflush(aggressor_a)   // evict from cache → forces DRAM access
    clflush(aggressor_b)
    mfence()               // serialise
```

### 4 · Flip detection

After hammering, scan the victim region byte-by-byte. Any byte that doesn't
match the fill pattern is a bit flip. Report virtual address, physical address,
and which bits changed.

---

## Expected results

| Hardware | Result |
|----------|--------|
| DDR3 (pre-2015, unmitigated) | Flips within seconds at ~2M iters |
| DDR4 (no TRR) | Flips possible, may need more iters |
| DDR4 (TRR enabled) | Flips rare; try TRRespass patterns |
| LPDDR4 / ECC | Flips corrected / suppressed |

If no flips appear:
- Try more iterations (`--iters 5000000`)
- Larger buffer (`--size 256`)
- Run `profile_dram.py` to fix bank masks
- Hardware may have TRR mitigation (DDR4 post-2018)

---

## Countermeasures (for defenders)

| Mitigation | Effect |
|------------|--------|
| ECC RAM | Detects/corrects single-bit flips |
| TRR (Target Row Refresh) | Tracks hammered rows, refreshes neighbours |
| PARA (Probabilistic Adjacent Row Activation) | Randomly refreshes neighbours |
| LPDDR5 / HBM | Dramatically higher refresh rate |
| `/proc/sys/vm/unprivileged_userfaultfd = 0` | Limits some exploit primitives |

---

## References

- Kim et al., "Flipping Bits in Memory Without Accessing Them" (ISCA 2014)
- Seaborn & Dullien, "Exploiting the DRAM Rowhammer Bug" (Google Project Zero, 2015)
- Pessl et al., "DRAMA: Exploiting DRAM Addressing for Cross-CPU Attacks" (USENIX Sec 2016)
- Frigo et al., "TRRespass: Exploiting the Many Sides of Target Row Refresh" (IEEE S&P 2020)
- Gruss et al., "Rowhammer.js: A Remote Software-Induced Fault Attack in JavaScript" (DIMVA 2016)
