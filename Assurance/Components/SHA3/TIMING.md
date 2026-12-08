# QSA-01A: Compiled-code and timing qualification

The campaign measures fixed-length, fixed-versus-pseudorandom input timing using dudect at immutable revision dc269651fb2567e46755cfb2a13d3875592968b5. The QSC source is unchanged at 9f152147ba5cec62b443753dad9df3e1886da880.

## Test register

| ID | Operation |
|---|---|
| QSC-SHA3-TIMING-CONTROL-001 | Class-dependent workload, positive control |
| QSC-SHA3-TIMING-CONTROL-002 | Fixed workload, negative control |
| QSC-SHA3-TIMING-001 | Compact 24-round Keccak permutation |
| QSC-SHA3-TIMING-002 | Unrolled 24-round Keccak permutation |
| QSC-SHA3-TIMING-003 | SHA3-256, 32-byte input (short-message path) |
| QSC-SHA3-TIMING-004 | SHA3-256, 257-byte input (long-message path) |

Each independent process uses one available logical CPU, 50,000 measurements per batch, one warm-up batch and at most 20 subsequent batches. Dudect's own threshold and stopping rule apply. The deterministic public fixture seed is recorded. The selected-test t-statistic and class counts, total uncropped accepted counts, logs and raw measurement files are retained. Each raw batch contains 49,999 class bytes followed by 49,999 little-endian signed 64-bit tick differences; the initial sorted warm-up batch is excluded. Dudect discards the first ten and negative differences when updating its statistics. Qualification requires detection of the positive control, a completed negative control without a detected difference, and completed target results. GitHub-hosted measurements constitute processor-specific virtualized screening evidence; repetitions on controlled hardware are a subsequent qualification profile.

## Compiled-code review

The prior analysis artifact is retrieved by its run and artifact identity, validated against its recorded file digests, and the exact retained executable is disassembled. The instruction inventory includes compiler-generated clones, direct control transfers and addressing expressions. It supports annotated data-flow review and formal binary verification. The timing executable has its own recorded identity.

## Reproduction

The dedicated branch-triggered workflow provisions GCC 14, retrieves the pinned dudect source and the prior evidence artifact, then calls the reusable runner:

    python3 Assurance/Common/Runners/gcc_timing.py Assurance/Components/SHA3/timing.json "$RUNNER_TEMP/qsa01a-timing" "$RUNNER_TEMP/qsa01a-prior" "$RUNNER_TEMP/dudect"

Results, raw measurements, instruction inventory, tool versions and artifact integrity manifests are collected automatically. The methodology is derived from Reparaz, Balasch and Verbauwhede, [dude, is my code constant time?](https://eprint.iacr.org/2016/1123).
