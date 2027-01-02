# ML-KEM (Kyber) key encapsulation assurance and verification evidence

Key encapsulation lets one party send a ciphertext from which the intended recipient recovers a shared secret. The checks compared the results of the two roles for the selected parameter sets.

The 32 jobs passed across 18,560 native cases. The record distinguishes the three standard parameter sets from the QRCS extension. Use the result for the named parameter set and measured source. A protocol that authenticates the peers has separate requirements.

[Methods, results and conclusion](../../../Assurance-Reports/Components/ML-KEM.md) · [Qualification decision](../../qualification-status.json#L816)

**Campaign QSA-07A | Scoped implementation qualification complete**

[Master catalogue](../../README.md) · [Test index](Results/README.md) · [Primary evidence](Results/artifacts.json) · [Technical assessment](Analysis/README.md)

## Qualification summary

ML-KEM (Kyber) key encapsulation: 32/32 jobs successful; scoped evidence retained. Evaluated scope: ML-KEM-512/768/1024, Kyber-1280 extension; qualified and selected APIs; scalar, AVX2, AVX-512 and ARM64.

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

## 1. Technology and implementation

ML-KEM is standardized in FIPS 203. The module-lattice key encapsulation mechanism's three standardized parameter sets are evaluated separately from the QRCS Kyber-1280 extension.

ML-KEM-512/768/1024, Kyber-1280 extension; qualified and selected APIs; scalar, AVX2, AVX-512 and ARM64.

Qualified production revision [c7a37bcfe3c845ebdf039fd6ba23dde72f5b5aa7](https://github.com/QRCS-CORP/QSC/commit/c7a37bcfe3c845ebdf039fd6ba23dde72f5b5aa7). Each primary record also identifies its exact assurance revision.

## 2. Test methodology and acceptance criteria

Public ACVP fixture correspondence, native functional and sanitizer execution, calibrated independent extension reference, timing, bounded and relational checks, fuzzing and performance.

Individual records distinguish completed observations, expected controls and separately held analytical dispositions.

## 3. Execution environment

The registered native compiler/backend/architecture combinations include msvc / avx2 / AMD64; msvc / scalar / AMD64; gcc / scalar / x86_64; gcc / avx512 / x86_64; gcc / arm / aarch64; clang / scalar / x86_64; gcc / avx2 / x86_64; clang / avx512 / x86_64; apple-clang / arm / arm64; clang / avx2 / x86_64. Exact job identities and settings are retained in the [execution register](Results/README.md).

| Workflow | Result |
|---|---:|
| [QSA-07A ML-KEM Native Qualification](https://github.com/QRCS-CORP/QSC/actions/runs/49878394454) | 21/21 |
| [QSA-07A extended qualification](https://github.com/QRCS-CORP/QSC/actions/runs/49875717339) | 7/7 |
| [QSA-07A ML-KEM Timing Analysis](https://github.com/QRCS-CORP/QSC/actions/runs/49878405660) | 1/1 |
| [QSA-07A Kyber-1280 Independent Reference](https://github.com/QRCS-CORP/QSC/actions/runs/49893759286) | 3/3 |

## 4. Results by discipline

The 20 native profiles produced 740 functional groups and 18,560 functional case executions. Sixteen distinct independent extension cases were repeated across three backends for 48 matched executions. Sanitizer, fuzz and timing observations retain their separate units.

| Test ID | Discipline | Recorded observations |
|---|---|---|
| [QSA-MLKEM-1024-FUNC-001](Results/Tests/QSA-MLKEM-1024-FUNC-001.json) | functional | 40 |
| [QSA-MLKEM-1280-FUNC-001](Results/Tests/QSA-MLKEM-1280-FUNC-001.json) | functional | 20 |
| [QSA-MLKEM-1280-REF-001](Results/Tests/QSA-MLKEM-1280-REF-001.json) | independent_reference | 3 |
| [QSA-MLKEM-512-FUNC-001](Results/Tests/QSA-MLKEM-512-FUNC-001.json) | functional | 40 |
| [QSA-MLKEM-768-FUNC-001](Results/Tests/QSA-MLKEM-768-FUNC-001.json) | functional | 40 |
| [QSA-MLKEM-BINSEC-001](Results/Tests/QSA-MLKEM-BINSEC-001.json) | binsec | 1 |
| [QSA-MLKEM-BINSEC-002](Results/Tests/QSA-MLKEM-BINSEC-002.json) | binsec | 1 |
| [QSA-MLKEM-CBMC-001](Results/Tests/QSA-MLKEM-CBMC-001.json) | cbmc | 1 |
| [QSA-MLKEM-CBMC-002](Results/Tests/QSA-MLKEM-CBMC-002.json) | cbmc | 1 |
| [QSA-MLKEM-COVERAGE-001](Results/Tests/QSA-MLKEM-COVERAGE-001.json) | coverage | 1 |
| [QSA-MLKEM-CT-001](Results/Tests/QSA-MLKEM-CT-001.json) | timing | 3 |
| [QSA-MLKEM-CT-002](Results/Tests/QSA-MLKEM-CT-002.json) | timing | 3 |
| [QSA-MLKEM-FUZZ-001](Results/Tests/QSA-MLKEM-FUZZ-001.json) | fuzz | 2 |

### Source coverage

Union of executable source-line identities across the scalar GCC coverage configurations. Inactive SIMD paths and noninstrumented code are outside this measure.

| Module | Executed / instrumented lines | Coverage |
| --- | --- | --- |
| intutils.c | 24/323 | 7.43% |
| kyber.c | 42/47 | 89.36% |
| kyberbase.c | 449/460 | 97.61% |
| memutils.c | 25/293 | 8.53% |
| sha3.c | 332/3024 | 10.98% |

[Coverage record](Results/coverage.json).

### Timing and selected verification

| Target label | Executions | Samples | Maximum absolute t | Recorded disposition |
| --- | --- | --- | --- | --- |
| encode pack | 3 | 3,149,307 | 2.002424 | no timing difference detected |
| encode decode | 3 | 3,149,307 | 1.545969 | no timing difference detected |

| Verification target | Result | Successful / recorded properties |
| --- | --- | --- |
| QSA-MLKEM-CBMC-001 | verified | 6253/6253 |
| QSA-MLKEM-CBMC-002 | verified | 6253/6253 |
| QSA-MLKEM-BINSEC-001 | verified | Relational/selected model |
| QSA-MLKEM-BINSEC-002 | verified | Relational/selected model |

The measured target outcomes are separate from synthetic measurement controls; the registered models and sample conditions delimit their interpretation.

## 5. Technical assessment

- The ARM64 Montgomery low-word multiplication uses unsigned modular arithmetic; the corresponding sanitizer profiles passed.
- The message-to-polynomial selection uses a compiler value barrier. The selected scalar timing profiles and two relational targets completed with qualified controls.
- Kyber-1280 is a QSC-specific extension. The independent parameterized oracle was calibrated against 180 standardized public cases and matched 16 extension cases on each of scalar, AVX2 and ARM64.

### Remaining acceptance scope

- Complete semantic reconciliation of release binaries, including interprocedural dispatch and all relevant targets.
- Inherited dependency property acceptance and configuration equivalence.
- Remaining targeted API, lifecycle and leakage obligations beyond the executed scope.

## 6. Evidence and reproduction

[Coverage](Results/coverage.json) · [Claims](Results/claims.json) · [Applicability](Results/applicability.json) · [Dependencies](Results/dependency-map.json) · [SHA-256 manifest](SHA256SUMS)

All original archives in the current accepted run set are retained with artifact and member hashes. Counts identify separate case, group, operation, sample and job units. The qualification records establish FIPS test-vector correspondence and the evaluated implementation properties for the documented configurations.

| Resource | Content |
| --- | --- |
| [Execution evidence](Results/README.md) | Stable test records and runner provenance |
| [Technical assessment](Analysis/README.md) | Assessment and acceptance disposition |
| [Structured results](Results/results.json) | Machine-readable outcomes |
| [Claims](Results/claims.json) | Evidence-backed claims |
| [Coverage](Results/coverage.json) | Measured coverage scope |
| [Applicability](Results/applicability.json) | Qualified scope and conditions |
| [Primary evidence](Results/artifacts.json) | Original artifacts and provenance |
| [Dependencies](Results/dependency-map.json) | Dependency conditions and identity |
| [Component manifest](SHA256SUMS) | Component integrity |
| [Global manifest](../../SHA256SUMS) | Assurance integrity |
