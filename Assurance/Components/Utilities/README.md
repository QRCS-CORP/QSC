# Memory, integer and configuration foundations assurance and verification evidence

**Campaign:** QSA-13A | **Disposition:** scoped execution evidence retained; full acceptance held.

[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)

## Qualification scope

memutils, intutils, donna128, transpose, cpuidex.

Original source: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Executed revisions and exact artifact profiles are retained in the result register.

## Recorded results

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

## Technical assessment

- Four bounded C-model contracts passed CBMC verification, and four selected scalar utility contracts passed BINSEC relational verification. Positive and negative controls qualified in each execution.
- GCC and Clang timing screens retained 999,780 measurements per operation per compiler for fixed 64-byte workloads. The maximum observed absolute t-statistic across equality, verification, conditional move and erasure was 2.529 (rounded upward), below the configured threshold of 10.
- Selected MSVC x64, GCC/Clang Linux ARM64 and AppleClang ARM64 object-code reviews confirmed explicit zero stores and examined comparison and conditional-move implementations. These observations do not constitute a whole-binary relational proof.
- These results apply to the recorded source identities, compilation profiles, bounds and tested contracts. See the [supplemental review](Analysis/supplemental-review.json) for exact statistics, formal property counts and evidence references.

## Applicability and reproduction

See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).
Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.

Executed workflow definitions:
- [assurance-foundation-preflight.yml](https://github.com/QRCS-CORP/QSC/blob/26d325fb419b77cab62e6d7debc021c91b01e0dd/.github/workflows/assurance-foundation-preflight.yml)
- [assurance-qsa-13a-supplemental.yml](https://github.com/QRCS-CORP/QSC/blob/26d325fb419b77cab62e6d7debc021c91b01e0dd/.github/workflows/assurance-qsa-13a-supplemental.yml)
- [assurance-qsa-13a-formal.yml](https://github.com/QRCS-CORP/QSC/blob/26d325fb419b77cab62e6d7debc021c91b01e0dd/.github/workflows/assurance-qsa-13a-formal.yml)
- [assurance-qsa-13a-timing.yml](https://github.com/QRCS-CORP/QSC/blob/26d325fb419b77cab62e6d7debc021c91b01e0dd/.github/workflows/assurance-qsa-13a-timing.yml)
- [assurance-qsa-13a-platform-binary.yml](https://github.com/QRCS-CORP/QSC/blob/26d325fb419b77cab62e6d7debc021c91b01e0dd/.github/workflows/assurance-qsa-13a-platform-binary.yml)
