# QSA-01B SHAKE implementation assurance

**GCC 14.2.0 | Linux x86-64 scalar | Source `9f152147ba5cec62b443753dad9df3e1886da880`**

QRCS SHAKE128, SHAKE256 and the SHAKE512 extension completed the registered independent-vector, sanitizer, coverage, timing and C-model verification campaigns. The Keccak permutation and state-lifecycle results from QSA-01A apply to the unchanged source baseline.

## Executed qualification

| Discipline | Result |
|---|---|
| Reference and sanitizer execution | 18 named groups; 2,352 cases per build; 4,704 cases across both builds |
| Selected functions | 14 / 14 |
| Selected lines | 285 / 286 (99.65%) |
| Raw branches | 246 / 428 (57.48%) |
| Machine-code extraction | 14 public symbols, with 23 public and internal symbols in the retained-binary inventory |
| CBMC | Seven target contracts verified; controls qualified |
| Dudect | Seven targets completed without a detected timing difference; controls qualified |

The single unexecuted source line is specific to a Keccak suffix with its high bit set. The SHAKE domain is 0x1f. See [coverage disposition](coverage-disposition.json).

## Fixed-public-length timing and C-model qualification

| Target | Input bytes | Output bytes | Maximum absolute t | CBMC |
|---|---:|---:|---:|---|
| SHAKE128 short | 32 | 32 | 1.921 | Verified |
| SHAKE128 multi-block | 257 | 337 | 1.501 | Verified |
| SHAKE256 short | 32 | 32 | 1.594 | Verified |
| SHAKE256 multi-block | 257 | 273 | 2.146 | Verified |
| SHAKE512 short | 32 | 32 | 1.969 | Verified |
| SHAKE512 multi-block | 257 | 145 | 1.760 | Verified |
| SHAKE256 fragmented | 17 | 137 | 1.826 | Verified |

Dudect accepted 999,780 uncropped observations per target at threshold 10 on a hosted x86-64 runner. CBMC used exact-size valid buffers, arbitrary input bytes, the registered public length pairs, unwind bound 520 with unwinding assertions, and the documented fragmented state-position assertions.

## Primary records

- [Functional and coverage evidence](https://github.com/QRCS-CORP/QSC/actions/runs/48213855678/artifacts/16240094863)
- [CBMC evidence](https://github.com/QRCS-CORP/QSC/actions/runs/48218942625/artifacts/16243748645)
- [Timing and retained compiled-code inventory](https://github.com/QRCS-CORP/QSC/actions/runs/48217035010/artifacts/16243433255)

The retained analysis executable SHA-256 is `3cd984669e34d9537c3c3becd62cff989026c2903f1d3b83627ce8ed95fc9565`. The dedicated formal-binary verification and final publication acceptance are tracked separately. This record describes the completed qualification disciplines.
