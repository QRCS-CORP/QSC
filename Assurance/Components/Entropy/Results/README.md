# QSA-06 randomness family execution index

The shared campaign recorded 372 passing named executions, 12 unavailable observations and two that did not apply. The latter categories receive no pass credit. The observations show how the tested providers handled requests. They do not measure the entropy available on a different device.

[Read the Entropy assessment](../../../../Assurance-Reports/Components/Entropy.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L480)

Source baseline: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Core execution: [run 49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805), [tested workflow revision](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94). Timing and formal execution: [run 49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696), [revision](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b). Selected formal retry: [run 49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014).

The scoped implementation executions are complete. Full assurance acceptance remains held pending the residual verification and dependency reconciliation recorded in the shared registers.

[Results JSON](results.json) · [Coverage](coverage.json) · [Claims](claims.json) · [Artifacts](artifacts.json) · [Applicability](applicability.json) · [Dependencies](dependency-map.json)

## Reconciled outcomes

The 12 intended core qualification jobs completed successfully. Nine release/sanitizer profiles plus the dedicated scalar GCC ThreadSanitizer and static/coverage profiles produced 300 named group executions: 288 passed, 12 unavailable RDP backend observations, zero failed applicable groups. The 20 generator harness executions exercised 1,080 public reference sequences and 2,160 matching expected-output comparisons. Eight owned C translation units produced zero GCC analyzer warnings. Both scalar Dudect controls and all four target timing measurements satisfied the registered screening criteria. Four selected CBMC targets verified; the original CSG unwind-bound failure is retained and reconciled with the successful selected retry.

| Scope | Result |
|---|---|
| GCC Linux x86-64 scalar, RDRAND, AVX2, AVX-512; Clang scalar and AVX2 | Release and ASan/UBSan; Linux leak detection |
| GCC Linux ARM64; Apple Clang macOS ARM64 | Release and ASan/UBSan; Linux leak detection on Linux |
| MSVC Windows x64 scalar | Release and AddressSanitizer |
| GCC scalar concurrency | ThreadSanitizer |
| GCC scalar static and coverage | Eight translation units; gcov union |
| GCC/Clang scalar CSG and HCG | Dudect fixed-length generation screens |
| CBMC 6.8.0 scalar | Selected rejection and disposal contracts |

All 17 original/retry archives were downloaded and their SHA-256 values matched the GitHub digests; 459 internal manifest entries verified. The preflight archive has no internal checksum manifest. Raw results and command records remain unchanged inside those archives.

## Supplemental execution and review

The supplemental contract and RDP campaigns passed 48 additional named test-group executions in four compiler/mode combinations, covering 12 new test IDs. Five performance jobs passed, with 37 successful and three unavailable target/host pairs, 74 request-size measurements and 370 timed batches. Nine supplemental archives and 106 internal manifest entries were verified. Combined core and supplemental functional totals: 348 group executions, 336 passed, 12 unavailable, zero failed. Performance observations are counted separately. Selected binary inspection covered 18 release executables, 36 symbol instances and 426 matching disassembly rows; full relational verification remains open.

[Supplemental register](supplemental-results.json) · [Performance](performance.json) · [Extended analytical review](../Extended-Analysis/README.md)

## Navigation

[Entropy](../README.md) · [CSG](../../CSG/README.md) · [HCG](../../HCG/README.md) · [SecureRandom](../../SecureRandom/README.md)

Stable IDs and each profile's exact execution results are indexed in results.json. The archive register maps artifact identifiers to original archive paths, digests and sizes. The coverage register records scalar union counts, and the applicability and dependency registers distinguish the remaining full acceptance obligations. GitHub Actions links are retention-limited; the complementary handoff archive preserves the original ZIP files for durable integration.

## Final-gate qualification results

All ten final-gate jobs succeeded. The [final-gate register](final-gate-progress.json) records 36 additional passing named group executions, two Darwin failure-status observations classified not applicable, 20,480 deterministic corpus cases, 50,000 instrumented fuzz executions, four verified relational targets and eight qualified checker-control executions. All ten final-gate primary archives and 326 internal manifest entries were independently verified. The relational scope is the registered scalar deterministic GCC executable, fixed public lengths and recorded runtime assumptions.

Combined named functional totals (excluding fuzzer and formal target counts): 386 observations, 372 passed, 12 unavailable and two not applicable; zero failed. Across the original, supplemental and final-gate campaigns, 36 primary archives and 891 internal manifest entries are recorded as verified. QSA-13A, QSA-14A and QSA-14B scoped foundation workflows succeeded, but upstream property/configuration acceptance is not established. Full transitive acceptance remains held.

## Integrated primary evidence

All 36 original ZIP archives are retained under [Archives](Archives/). [Retained archive register](retained-archives.json) identifies their exact SHA-256, original run and local path. [Individual test records](Tests/) and [original execution JSON](Executions/) provide machine-readable discovery. The archives remain the primary evidence; original records and the superseded verification attempt are retained unchanged.
