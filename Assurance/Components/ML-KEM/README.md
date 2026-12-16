# ML-KEM (Kyber) key encapsulation assurance and verification evidence

**Campaign QSA-07A | Scoped implementation qualification complete**

[Master catalogue](../../README.md) · [Test index](Results/README.md) · [Primary evidence](Results/artifacts.json) · [Technical assessment](Analysis/README.md)

## Qualification scope

ML-KEM-512/768/1024, Kyber-1280 extension; qualified and selected APIs; scalar, AVX2, AVX-512 and ARM64.

Qualified production revision [c7a37bcfe3c845ebdf039fd6ba23dde72f5b5aa7](https://github.com/QRCS-CORP/QSC/commit/c7a37bcfe3c845ebdf039fd6ba23dde72f5b5aa7). Each primary record also identifies its exact assurance revision.

## Execution summary

| Measure | Result |
|---|---:|
| Internal manifest entries verified | 1,502 |
| Archive members hashed | 1,559 |
| Native functional groups | 740 |
| Native functional cases | 18,560 |
| Native performance groups | 70 |
| Native performance cases | 53,760 |
| Sanitizer groups | 296 |
| Static warnings | 0 |
| Timing controls | 6 |
| Timing target observations | 6 |
| Timing target samples | 6,298,614 |
| Fuzz invocations | 100,000 |
| Cbmc control qualified | 2 |
| Cbmc verified | 2 |
| Binsec control qualified | 4 |
| Binsec verified | 2 |
| Independent reference case executions | 48 |
| Independent reference distinct cases | 16 |
| Successful jobs | 32 |
| Workflows | 4 |
| Original archives | 32 |
| Native profiles | 20 |
| Stable test ids | 41 |
| Indexed observations | 850 |

## Qualification workflows

| Workflow | Result |
|---|---:|
| [QSA-07A ML-KEM Native Qualification](https://github.com/QRCS-CORP/QSC/actions/runs/49878394454) | 21/21 |
| [QSA-07A extended qualification](https://github.com/QRCS-CORP/QSC/actions/runs/49875717339) | 7/7 |
| [QSA-07A ML-KEM Timing Analysis](https://github.com/QRCS-CORP/QSC/actions/runs/49878405660) | 1/1 |
| [QSA-07A Kyber-1280 Independent Reference](https://github.com/QRCS-CORP/QSC/actions/runs/49893759286) | 3/3 |

## Technical assessment

- The ARM64 Montgomery low-word multiplication uses unsigned modular arithmetic; the repaired sanitizer profiles passed.
- The message-to-polynomial selection uses a compiler value barrier. The selected scalar timing profiles and two relational targets completed with qualified controls.
- Kyber-1280 is a QSC-specific extension. The independent parameterized oracle was calibrated against 180 standardized public cases and matched 16 extension cases on each of scalar, AVX2 and ARM64.

## Reproduction and applicability

[Coverage](Results/coverage.json) · [Claims](Results/claims.json) · [Applicability](Results/applicability.json) · [Dependencies](Results/dependency-map.json) · [SHA-256 manifest](SHA256SUMS)

All original archives in the current accepted run set are retained with artifact and member hashes. Counts identify separate case, group, operation, sample and job units. FIPS test-vector correspondence and selected implementation checks do not assert certification or universal leakage resistance.
