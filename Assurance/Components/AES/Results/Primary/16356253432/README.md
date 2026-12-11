# AES compiled-code and timing evidence

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Status: screening_completed

## GitHub-hosted fixed-versus-random timing screening

| Test | Status | Samples in selected test | Maximum absolute t |
|---|---|---:|---:|
| QSC-AES-TIMING-CONTROL-001 | timing_difference_detected | 49655 | 2114.641583004348 |
| QSC-AES-TIMING-CONTROL-002 | no_timing_difference_detected | 962032 | 1.810108498787565 |
| QSC-AES-TIMING-001 | no_timing_difference_detected | 486501 | 2.123763277662654 |
| QSC-AES-TIMING-002 | no_timing_difference_detected | 999780 | 2.293421377196316 |
| QSC-AES-TIMING-003 | no_timing_difference_detected | 253947 | 2.593505553298297 |
| QSC-AES-TIMING-004 | no_timing_difference_detected | 789218 | 3.005252580358759 |
| QSC-AES-TIMING-005 | no_timing_difference_detected | 979894 | 2.93244962230143 |
| QSC-AES-TIMING-006 | no_timing_difference_detected | 649098 | 2.215005282357454 |
| QSC-AES-TIMING-007 | no_timing_difference_detected | 999780 | 2.651131071446043 |
| QSC-AES-TIMING-008 | no_timing_difference_detected | 997049 | 2.1428080813975283 |

## Compiled-code evidence

Retained-binary instruction inventory: separate_concurrent_analysis

## Qualification scope

Fixed-public-length, hosted-runner timing measurements and retained executable instruction inventory.
