# ML-DSA (Dilithium) digital signatures assurance and verification evidence

**Campaign QSA-08A | Scoped implementation qualification complete**

[Master catalogue](../../README.md) · [Test index](Results/README.md) · [Primary evidence](Results/artifacts.json) · [Technical assessment](Analysis/README.md)

## Qualification scope

ML-DSA-44/65/87 pure-message APIs, deterministic and hedged modes; scalar, AVX2, AVX-512 and ARM64.

Qualified production revision [20bf169bd9d64af6b904e633bc97cb7674ca31fa](https://github.com/QRCS-CORP/QSC/commit/20bf169bd9d64af6b904e633bc97cb7674ca31fa). Each primary record also identifies its exact assurance revision.

## Execution summary

| Measure | Result |
|---|---:|
| Internal manifest entries verified | 2,228 |
| Archive members hashed | 2,279 |
| Native functional groups | 960 |
| Native functional cases | 17,040 |
| Sanitizer groups | 384 |
| Static warnings | 0 |
| Independent reference case executions | 852 |
| Independent reference distinct cases | 210 |
| Timing controls | 4 |
| Timing target observations | 4 |
| Timing target samples | 4,199,076 |
| Fuzz invocations | 20,000 |
| Supplemental performance groups | 6 |
| Supplemental performance operations | 2,304 |
| Cbmc control qualified | 2 |
| Cbmc verified | 2 |
| Binsec control qualified | 2 |
| Binsec verified | 1 |
| Successful jobs | 29 |
| Workflows | 3 |
| Original archives | 29 |
| Native profiles | 20 |
| Stable test ids | 32 |
| Indexed observations | 1,000 |

## Qualification workflows

| Workflow | Result |
|---|---:|
| [QSA-08A ML-DSA Native Qualification](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) | 21/21 |
| [QSA-08A ML-DSA Independent Reference](https://github.com/QRCS-CORP/QSC/actions/runs/49895574453) | 2/2 |
| [QSA-08A ML-DSA Implementation Analysis](https://github.com/QRCS-CORP/QSC/actions/runs/49895574647) | 6/6 |

## Technical assessment

- The ARM64 Montgomery low-word multiplication uses unsigned modular arithmetic. The repaired GCC and Apple Clang sanitizer profiles each completed 48 named groups with zero failures.
- Independent dilithium-py correspondence covered 210 distinct public fixtures including deterministic and hedged signing; the same fixture corpus was exercised on scalar and AVX2.
- Polynomial codec timing screens, bounded checks and selected scalar binary verification establish scoped properties; complete signing leakage analysis remains a separate obligation.

## Reproduction and applicability

[Coverage](Results/coverage.json) · [Claims](Results/claims.json) · [Applicability](Results/applicability.json) · [Dependencies](Results/dependency-map.json) · [SHA-256 manifest](SHA256SUMS)

All original archives in the current accepted run set are retained with artifact and member hashes. Counts identify separate case, group, operation, sample and job units. FIPS test-vector correspondence and selected implementation checks do not assert certification or universal leakage resistance.
