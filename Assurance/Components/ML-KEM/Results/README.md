# QSA-07A-R1 corrected-source qualification results

Source: 737eefa77d2a0f59a0fdf7efc10e85a132ac8c92. Core regression and independent reference qualification complete. Full assurance acceptance remains held.

| Metric | Result |
|---|---:|
| Core jobs, including preflight | 21/21 |
| Independent Kyber-1280 reference jobs | 3/3 |
| Named core and reference group executions | 813 passed |
| NIST public ACVP case executions | 9,600 |
| Deterministic round-trip case executions | 8,960 |
| Independent rank-5 case executions | 48 |
| Reference calibration case executions | 540 |
| Performance observations | 210 |
| GCC analyzer warnings in four build logs | 0 |
| Original corrected-source artifact archives verified | 24 |
| Internal manifest entries verified | 1,153 |

All ten release jobs, eight sanitizer jobs, coverage and static-analysis jobs and preflight succeeded. The prior GCC and Clang AVX2 and GCC ARM64 sanitizer failures are resolved in the tested configurations. The macOS sanitizer job succeeded on the corrected revision. The three independent reference jobs each compared 16 rank-5 cases following calibration against 180 NIST cases.

Coverage for the parameter-qualified scalar arithmetic implementation ranges from 94.59% to 97.30% of instrumented lines. Coverage of the public wrapper varies by parameter, with rank-5 wrapper coverage 48.94%; these are not full interface or backend coverage claims. Release disassembly is collected, not a completed semantic or relational verification.

[Machine-readable result and artifact register](r1-results.json). [Original campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49603742566) · [Corrected-source campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49694835701) · [Independent reference campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49695199257).

Remaining: implementation-specific bounded formal verification, statistical timing, relational and semantic binary verification, coverage-guided fuzzing, and inherited property acceptance. No additional production source changes were made. No FIPS 203 status is assigned to the rank-5 extension.
