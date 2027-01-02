# Memory, integer and configuration foundations assurance and verification evidence

These routines move and compare bytes, perform integer operations and select processor features. Cryptographic callers depend on them to respect the supplied buffer boundaries.

All 36 initial and supplemental targets passed. The measurements cover the selected memory, arithmetic and processor support contracts. Use the contract for the particular operation and processor path. A check of one implementation cannot qualify every accelerated path.

[Methods, results and conclusion](../../../Assurance-Reports/Components/Utilities.md) · [Qualification decision](../../qualification-status.json#L681)

**Campaign:** QSA-13A | **Disposition:** registered implementation qualification evidence consolidated.

[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)

## Qualification summary

Memory, integer and configuration foundations: 10/10 initial and 26/26 supplemental targets passed; scoped evidence retained. Evaluated scope: memutils, intutils, donna128, transpose, cpuidex.

| Measurement | Outcome |
|---|---:|
| Initial targets passed | 10 |
| Supplemental targets passed | 26 |
| Successful targets | 36 |
| Primary archives | 37 |
| Current archives | 36 |
| Superseded archives | 1 |
| Github digest matches | 37 |
| Internal manifest entries verified | 228 |
| Stable test ids | 37 |
| Indexed execution records | 270 |

## 1. Technology and implementation

Memory, integer and configuration foundations provide buffer operations, integer arithmetic, transposition and processor feature selection to the library's cryptographic implementations.

memutils, intutils, donna128, transpose, cpuidex.

Original source: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Executed revisions and exact artifact profiles are retained in the result register.

## 2. Test methodology and acceptance criteria

Native and supplemental regression, instrumented baseline execution, selected bounded and relational contracts, statistical timing, and platform object-code inspection.

Individual records identify completed observations, expected controls and the applicable analytical methods.

## 3. Execution environment

Recorded successful job labels include `windows-2022 / msvc / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / coverage`, `ubuntu-24.04 / gcc / AVX2 / native`, `ubuntu-24.04 / gcc / BASELINE / asan-ubsan`, `ubuntu-24.04 / gcc / AVX512 / native`, `ubuntu-24.04 / clang / BASELINE / native`, `ubuntu-24.04 / gcc / AVX / native`, `ubuntu-24.04 / gcc / BASELINE / static`, `ubuntu-24.04 / gcc / BASELINE / native`, `macos-15 / clang / BASELINE / native`, `ubuntu-24.04 / clang / AVX512 / native`, `ubuntu-24.04 / gcc / AVX512 / asan-ubsan`, `ubuntu-24.04 / clang / AVX / native`, `ubuntu-24.04 / clang / AVX2 / native`, `ubuntu-24.04 / gcc / AVX / asan-ubsan`, `ubuntu-24.04 / gcc / AVX2 / asan-ubsan`, `CBMC QSA-13A-CBMC-002`, `BINSEC QSA-13A-BINSEC-004`. The [execution register](Results/README.md) locates precise settings and revisions.

## 4. Results by discipline

| Test ID | Current outcomes | All indexed observations |
|---|---|---|
| [QSA-13A-ALLOCATION](Results/Tests/QSA-13A-ALLOCATION.json) | PASS: 10 | 11 |
| [QSA-13A-BINSEC-001](Results/Tests/QSA-13A-BINSEC-001.json) | Verified: 1 | 1 |
| [QSA-13A-BINSEC-002](Results/Tests/QSA-13A-BINSEC-002.json) | Verified: 1 | 1 |
| [QSA-13A-BINSEC-003](Results/Tests/QSA-13A-BINSEC-003.json) | Verified: 1 | 1 |
| [QSA-13A-BINSEC-004](Results/Tests/QSA-13A-BINSEC-004.json) | Verified: 1 | 1 |
| [QSA-13A-CBMC-001](Results/Tests/QSA-13A-CBMC-001.json) | Verified: 1 | 1 |
| [QSA-13A-CBMC-002](Results/Tests/QSA-13A-CBMC-002.json) | Verified: 1 | 1 |
| [QSA-13A-CBMC-003](Results/Tests/QSA-13A-CBMC-003.json) | Verified: 1 | 1 |
| [QSA-13A-CBMC-004](Results/Tests/QSA-13A-CBMC-004.json) | Verified: 1 | 1 |
| [QSA-13A-CT-000](Results/Tests/QSA-13A-CT-000.json) | Control qualified: 2 | 2 |
| [QSA-13A-CT-001](Results/Tests/QSA-13A-CT-001.json) | Control qualified: 2 | 2 |
| [QSA-13A-CT-002](Results/Tests/QSA-13A-CT-002.json) | No timing difference detected: 2 | 2 |
| [QSA-13A-CT-003](Results/Tests/QSA-13A-CT-003.json) | No timing difference detected: 2 | 2 |
| [QSA-13A-CT-004](Results/Tests/QSA-13A-CT-004.json) | No timing difference detected: 2 | 2 |
| [QSA-13A-CT-005](Results/Tests/QSA-13A-CT-005.json) | No timing difference detected: 2 | 2 |
| [QSA-13A-F01](Results/Tests/QSA-13A-F01.json) | PASS: 10 | 11 |
| [QSA-13A-F02](Results/Tests/QSA-13A-F02.json) | PASS: 10 | 11 |
| [QSA-13A-F03](Results/Tests/QSA-13A-F03.json) | PASS: 10 | 11 |
| [QSA-13A-F04](Results/Tests/QSA-13A-F04.json) | PASS: 10 | 11 |
| [QSA-13A-INTEGER_REFERENCE](Results/Tests/QSA-13A-INTEGER_REFERENCE.json) | PASS: 10 | 11 |
| [QSA-13A-MEMORY_BOUNDARY](Results/Tests/QSA-13A-MEMORY_BOUNDARY.json) | PASS: 10 | 11 |
| [QSA-13A-S01](Results/Tests/QSA-13A-S01.json) | PASS: 16 | 16 |
| [QSA-13A-S02](Results/Tests/QSA-13A-S02.json) | PASS: 16 | 16 |
| [QSA-13A-S03](Results/Tests/QSA-13A-S03.json) | PASS: 16 | 16 |
| [QSA-13A-S04](Results/Tests/QSA-13A-S04.json) | PASS: 16 | 16 |
| [QSA-13A-allocation_resize](Results/Tests/QSA-13A-allocation_resize.json) | PASS: 10 | 11 |
| [QSA-13A-core](Results/Tests/QSA-13A-core.json) | Passed: 10 | 11 |
| [QSA-13A-extended](Results/Tests/QSA-13A-extended.json) | Passed: 10 | 11 |
| [QSA-13A-initial](Results/Tests/QSA-13A-initial.json) | Passed: 10 | 11 |
| [QSA-13A-integer_encoding](Results/Tests/QSA-13A-integer_encoding.json) | PASS: 10 | 11 |
| [QSA-13A-integer_verify_select](Results/Tests/QSA-13A-integer_verify_select.json) | PASS: 10 | 11 |
| [QSA-13A-memory_copy_bounds](Results/Tests/QSA-13A-memory_copy_bounds.json) | PASS: 10 | 11 |
| [QSA-13A-supplemental](Results/Tests/QSA-13A-supplemental.json) | Passed: 16 | 16 |
| [QSA-13A-ubuntu-24.04-gcc-AVX2-native](Results/Archives/github-actions-artifact-16828214221.zip) | 49433119454 | current |
| [QSA-13A-ubuntu-24.04-gcc-AVX512-native](Results/Archives/github-actions-artifact-16828743942.zip) | 49433119454 | current |
| [QSA-13A-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16829239555.zip) | 49433119454 | current |
| [QSA-13A-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16829558045.zip) | 49433119454 | superseded |
| [QSA-13A-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16829787272.zip) | 49433119454 | current |
| [QSA-13A-ubuntu-24.04-gcc-AVX-native](Results/Archives/github-actions-artifact-16829822272.zip) | 49433119454 | current |
| [QSA-13A-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16830036957.zip) | 49433119454 | current |
| [QSA-13A-ubuntu-24.04-gcc-BASELINE-static](Results/Archives/github-actions-artifact-16830263000.zip) | 49433119454 | current |
| [QSA-13A-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16830282879.zip) | 49433119454 | current |
| [QSA-13A-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16831944769.zip) | 49438272373 | current |
| [QSA-13A-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16833068742.zip) | 49438272373 | current |
| [QSA-13A-supplemental-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16838884042.zip) | 49455783115 | current |
| [QSA-13A-supplemental-ubuntu-24.04-gcc-AVX-asan-ubsan](Results/Archives/github-actions-artifact-16839378742.zip) | 49455783115 | current |
| [QSA-13A-supplemental-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16839919217.zip) | 49455783115 | current |
| [QSA-13A-supplemental-ubuntu-24.04-clang-AVX-native](Results/Archives/github-actions-artifact-16839959100.zip) | 49455783115 | current |
| [QSA-13A-supplemental-ubuntu-24.04-gcc-AVX512-asan-ubsan](Results/Archives/github-actions-artifact-16840004042.zip) | 49455783115 | current |
| [QSA-13A-supplemental-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16840137734.zip) | 49455783115 | current |
| [QSA-13A-supplemental-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16840152870.zip) | 49455783115 | current |
| [QSA-13A-supplemental-ubuntu-24.04-clang-AVX2-native](Results/Archives/github-actions-artifact-16840565028.zip) | 49455783115 | current |
| [QSA-13A-supplemental-ubuntu-24.04-clang-AVX512-native](Results/Archives/github-actions-artifact-16840605215.zip) | 49455783115 | current |
| [QSA-13A-supplemental-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16840655105.zip) | 49455783115 | current |
| [QSA-13A-supplemental-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16840675062.zip) | 49455783115 | current |
| [QSA-13A-supplemental-ubuntu-24.04-gcc-AVX2-asan-ubsan](Results/Archives/github-actions-artifact-16840695131.zip) | 49455783115 | current |
| [QSA-13A-timing-clang-1](Results/Archives/github-actions-artifact-16840428472.zip) | 49456461223 | current |
| [QSA-13A-timing-gcc-1](Results/Archives/github-actions-artifact-16840805953.zip) | 49456461223 | current |
| [QSA-13A-platform-binary-ubuntu-24.04-arm-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16839289720.zip) | 49456508465 | current |
| [QSA-13A-platform-binary-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16840304100.zip) | 49456508465 | current |
| [QSA-13A-platform-binary-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16840790706.zip) | 49456508465 | current |
| [QSA-13A-platform-binary-ubuntu-24.04-arm-clang-BASELINE-native](Results/Archives/github-actions-artifact-16841140554.zip) | 49456508465 | current |

### Source coverage

Initial configuration: Linux GCC 13.3.0, Debug, BASELINE.

| Module | Executable lines | Lines executed | Branches reached | Branch outcomes taken |
| --- | --- | --- | --- | --- |
| memutils.c | 356 | 27.25% | 38.99% | 20.75% |
| intutils.c | 359 | 20.06% | 16.48% | 9.89% |
| donna128.c | 94 | 0% | 0% | 0% |
| transpose.c | 57 | 0% | 0% | 0% |
| cpuidex.c | 283 | 0% | 0% | 0% |

Supplemental harnesses retain separate coverage denominators:

| Profile | Module | Lines executed |
| --- | --- | --- |
| GCC Debug BASELINE, supplemental standalone harness; not combined with initial coverage | memutils | 8.71% |
| GCC Debug BASELINE, supplemental standalone harness; not combined with initial coverage | intutils | 7.52% |
| GCC Debug BASELINE, supplemental standalone harness; not combined with initial coverage | donna128 | 78.72% |
| GCC Debug BASELINE, supplemental standalone harness; not combined with initial coverage | transpose | 77.19% |
| GCC Debug BASELINE, supplemental standalone harness; not combined with initial coverage | cpuidex | 67.14% |

The [coverage register](Results/coverage.json) preserves the original artifact references and measured scope. Separate harness percentages are not aggregated.

## 5. Technical assessment

- Four bounded C-model contracts passed CBMC verification, and four selected scalar utility contracts passed BINSEC relational verification. Positive and negative controls qualified in each execution.
- GCC and Clang timing screens retained 999,780 measurements per operation per compiler for fixed 64-byte workloads. The maximum observed absolute t-statistic across equality, verification, conditional move and erasure was 2.529 (rounded upward), below the configured threshold of 10.
- Selected MSVC x64, GCC/Clang Linux ARM64 and AppleClang ARM64 object-code reviews confirmed explicit zero stores and examined comparison and conditional-move implementations. These observations do not constitute a whole-binary relational proof.
- These results apply to the recorded source identities, compilation profiles, bounds and tested contracts. See the [supplemental review](Analysis/supplemental-review.json) for exact statistics, formal property counts and evidence references.

### Remaining acceptance scope

- Remaining public API applicability and coverage gaps; no blanket constant-time, all-width or full-ISA formal claim.

## 6. Evidence and reproduction

See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).
Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.

Executed workflow definitions:
- [assurance-foundation-preflight.yml](https://github.com/QRCS-CORP/QSC/blob/26d325fb419b77cab62e6d7debc021c91b01e0dd/.github/workflows/assurance-foundation-preflight.yml)
- [assurance-qsa-13a-supplemental.yml](https://github.com/QRCS-CORP/QSC/blob/26d325fb419b77cab62e6d7debc021c91b01e0dd/.github/workflows/assurance-qsa-13a-supplemental.yml)
- [assurance-qsa-13a-formal.yml](https://github.com/QRCS-CORP/QSC/blob/26d325fb419b77cab62e6d7debc021c91b01e0dd/.github/workflows/assurance-qsa-13a-formal.yml)
- [assurance-qsa-13a-timing.yml](https://github.com/QRCS-CORP/QSC/blob/26d325fb419b77cab62e6d7debc021c91b01e0dd/.github/workflows/assurance-qsa-13a-timing.yml)
- [assurance-qsa-13a-platform-binary.yml](https://github.com/QRCS-CORP/QSC/blob/26d325fb419b77cab62e6d7debc021c91b01e0dd/.github/workflows/assurance-qsa-13a-platform-binary.yml)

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
