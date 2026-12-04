# Performance experiments that did not help

This file records optimization attempts that were measured and then dropped,
so they are not tried again without a new reason. Changes that were kept are
in the git history.

## How the numbers were measured

- Machine: AMD Ryzen 7 7700X, linux/amd64, Go 1.26.
- Benchmarks: `go test -run xxx -bench <name> -count N`, compared with
  `benchstat`. A/B runs alternate the two versions to reduce noise. "p" is the
  benchstat p-value; n is the number of runs per version.
- Hash benchmarks: `BenchmarkFuzzyBytes64K`, `1M`, `64M` (pseudo-random data).
- Distance benchmarks: `BenchmarkDistanceFull`, `BenchmarkDistanceNoMatch`, and
  `BenchmarkDistanceRealPairs`, which runs all pairs of the first 128 hashes in
  `ssdeep_results.json` ("real pairs"; most pairs have no common substring).
- Every candidate first had to give output identical to the code it replaced.

## Hashing (`Write`, `writeTail`, `sumHashLanes`)

### All eight lane words in registers, no loop

- Idea: keep all 4 words of `h1` and all 4 words of `h2` in local variables and
  update all 8 on every byte, with no loop and no branch.
- Result: slower. 1 MB: 194 MB/s against 224 MB/s; 64 MB: 191 MB/s against
  228 MB/s (about -13%).
- Why: 8 SWAR updates per byte, where usually only 2 to 4 are needed. The
  extra work costs more than the saved loads and stores.
- Kept instead: words `lo` and `lo+1` in registers, other words in memory
  (and later a path that updates only word `lo`).

### Cheap mask test before `isTrigger`

- Idea: a multiple of `3 << k` is also a multiple of `1 << k`, so test
  `(rh+1) & mask != 0` first and call `isTrigger` only when it is zero.
- Result: slower. 64K -4.0%, 1M -5.7%, 64M -5.3% (p=0.002, n=6).
- Why (probable): one more live value (`mask`) in a loop that already spills
  registers, and one more branch per byte.

### Lookup table for the lane byte

- Idea: replace `uint64(b&0x3f) * laneOnes` with a 2 KB table
  `laneByte[b]`, to save the 64-bit constant register, an AND and a multiply.
- Result: no measurable change. Geomean +0.4%, all p > 0.06 (n=6).
- Dropped because it adds a table for no gain.

## Distance (`hasCommonSubstring`, `Distance`)

### Exact 7-byte keys in `hasCommonSubstring`

- Idea: two strings share a 7-byte substring exactly when two 7-byte windows
  are equal. Pack each window into a `uint64` key
  (`key = (key<<8 | c) & (1<<56 - 1)`), filter with a multiply-shift hash of
  the key, and compare keys directly instead of rolling hash plus string
  compare.
- Result: identical results on 1,000,000 random pairs, but real pairs 7.3%
  slower (p=0.002, n=6); `DistanceFull` and `DistanceNoMatch` unchanged.
- Why: both filters let the same share of windows through (6.4% at 512 bits),
  so the compare loop runs as often as before, and the two multiplies per
  window cost about as much as the rolling hash they replace.

### Filter size other than 4096 bits

Filter in `hasCommonSubstring`, compared with the 512-bit filter used before
(n=6):

| Filter size | `DistanceNoMatch` | Real pairs |
|---|---|---|
| 1024 bits | +15.0% (slower) | -5.5% |
| 2048 bits | -6.3% | -11.8% |
| 4096 bits (kept) | -27.4% | -16.5% |

8192 bits compared with 4096 bits: `DistanceFull` +4.6% (p=0.004), the other
benchmarks showed no significant change. The larger filter costs more to clear
and does not filter out enough more windows to pay for it.

Measured share of windows of real hashes that get past the filter: 1 in 16 at
512 bits, 1 in 84 at 4096 bits.

### `eliminateSequences` only on the parts a case uses

- Idea: in `Distance`, check the block sizes first and call
  `eliminateSequences` only on the hash parts that the matching case compares
  (2 parts when one block size is double the other, none when they cannot be
  compared).
- Result: slower. `DistanceFull` +10.2%, `DistanceNoMatch` +11.6%
  (p=0.002, n=6); real pairs -2% (not significant, p=0.065).
- Why (probable): six call sites instead of four change how the compiler
  inlines `eliminateSequences` into `Distance`.
