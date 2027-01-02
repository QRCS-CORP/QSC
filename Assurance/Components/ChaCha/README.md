# ChaCha cryptographic assurance and verification evidence

The stream interface encrypts bytes, while the authenticated interface also checks records. The campaign evaluated both roles and tracked the state used between calls.

The combined ChaCha and Poly1305 campaign passed all 29 intended jobs. Its 312 group executions include 104 checks of the stream interface. The shared total includes the standalone Poly1305 checks. Identify the interface before applying a result to a record format.

[Methods, results and conclusion](../../../Assurance-Reports/Components/ChaCha.md) · [Qualification decision](../../qualification-status.json#L580)

**Campaign:** QSA-16 | **Disposition:** registered implementation qualification evidence consolidated.

[QSC assurance overview](../../README.md) | [Machine-readable results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md) | [Design basis](Design/README.md)

## Qualification summary

ChaCha20 and ChaCha20-Poly1305: 29/29 shared campaign jobs successful; retained scoped evidence. Evaluated scope: ChaCha stream, legacy and RFC 8439 key profiles, Poly1305 and authenticated record processing; tested native, timing, dynamic and bounded formal configurations.

| Measurement | Outcome |
|---|---:|
| Successful jobs | 29 |
| Intended jobs | 29 |
| Primary archives | 31 |
| Current archives | 29 |
| Superseded archives | 2 |
| Github digest matches | 31 |
| Internal manifest entries verified | 732 |
| Stable test ids | 34 |
| Indexed execution records | 391 |
| Timing target profile executions | 21 |
| Maximum recorded target absolute t | 2.9357598186927154 |
| Selected formal target executions | 6 |

Individual [test records](Results/README.md) preserve the original observations, exact profiles and archive members. Controls and superseded attempts remain distinct from current target outcomes.

## 1. Technology and implementation

ChaCha is an ARX stream cipher. The shared qualification evaluates the stream operation, Poly1305 and authenticated composition, distinguishing RFC 8439 and legacy key profiles.

ChaCha stream, legacy and RFC 8439 key profiles, Poly1305 and authenticated record processing; tested native, timing, dynamic and bounded formal configurations.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46). Executed assurance revision: [f81cb304d64678a080aab9c2e701096a9c87d572](https://github.com/QRCS-CORP/QSC/commit/f81cb304d64678a080aab9c2e701096a9c87d572). [Original workflow run](https://github.com/QRCS-CORP/QSC/actions/runs/49215961666).

## 2. Test methodology and acceptance criteria

Independent function and known-answer comparisons, state lifecycle, timing, selected bounded and relational verification, fuzzing, concurrency and measured performance.

Individual records identify completed observations, expected controls and the applicable analytical methods.

## 3. Execution environment

Recorded successful job labels include `gcc-avx512`, `gcc-arm`, `clang-avx2`, `clang-arm`, `clang-arm-scalar`, `msvc-scalar`, `clang-scalar`, `clang-avx512`, `clang-avx`, `gcc-scalar`, `preflight`, `gcc-avx2`, `gcc-avx`, `binsec`, `gcc-arm-scalar`, `cbmc`. The [execution register](Results/README.md) locates precise settings and revisions.

## 4. Results by discipline

The current named-group register records 312 passing group executions. Dynamic records marked executed and review pending are retained separately from verified formal targets.

| Test ID | Indexed executions | Recorded outcomes (all attempts) |
|---|---|---|
| [QSA-16-CT-AEAD-17](Results/Tests/QSA-16-CT-AEAD-17.json) | 5 | No timing difference detected: 5 |
| [QSA-16-CT-POLY-17](Results/Tests/QSA-16-CT-POLY-17.json) | 5 | No timing difference detected: 5 |
| [QSA-16-CT-POLY-8320](Results/Tests/QSA-16-CT-POLY-8320.json) | 3 | No timing difference detected: 3 |
| [QSA-16-CT-STREAM-64](Results/Tests/QSA-16-CT-STREAM-64.json) | 5 | No timing difference detected: 5 |
| [QSA-16-CT-STREAM-8320](Results/Tests/QSA-16-CT-STREAM-8320.json) | 3 | No timing difference detected: 3 |
| [QSA-AEAD-BINSEC-001](Results/Tests/QSA-AEAD-BINSEC-001.json) | 1 | Verified: 1 |
| [QSA-AEAD-BMC-001](Results/Tests/QSA-AEAD-BMC-001.json) | 1 | Verified: 1 |
| [QSA-AEAD-FUNC-001](Results/Tests/QSA-AEAD-FUNC-001.json) | 26 | PASS: 26 |
| [QSA-AEAD-FUNC-001-KAT](Results/Tests/QSA-AEAD-FUNC-001-KAT.json) | 26 | PASS: 26 |
| [QSA-AEAD-FUNC-002](Results/Tests/QSA-AEAD-FUNC-002.json) | 26 | PASS: 26 |
| [QSA-AEAD-FUZZ-001](Results/Tests/QSA-AEAD-FUZZ-001.json) | 1 | Executed; review pending: 1 |
| [QSA-AEAD-STATE-001](Results/Tests/QSA-AEAD-STATE-001.json) | 26 | PASS: 26 |
| [QSA-AEAD-STATE-002](Results/Tests/QSA-AEAD-STATE-002.json) | 26 | PASS: 26 |
| [QSA-AEAD-THREAD-001](Results/Tests/QSA-AEAD-THREAD-001.json) | 1 | Executed; review pending: 1 |
| [QSA-CHACHA-BINSEC-001](Results/Tests/QSA-CHACHA-BINSEC-001.json) | 1 | Verified: 1 |
| [QSA-CHACHA-BMC-001](Results/Tests/QSA-CHACHA-BMC-001.json) | 1 | Verified: 1 |
| [QSA-CHACHA-FUNC-001](Results/Tests/QSA-CHACHA-FUNC-001.json) | 26 | PASS: 26 |
| [QSA-CHACHA-FUNC-002](Results/Tests/QSA-CHACHA-FUNC-002.json) | 26 | PASS: 26 |
| [QSA-CHACHA-STATE-001](Results/Tests/QSA-CHACHA-STATE-001.json) | 26 | PASS: 26 |
| [QSA-CHACHA-STATE-002](Results/Tests/QSA-CHACHA-STATE-002.json) | 26 | PASS: 26 |
| [QSA-POLY1305-BINSEC-001](Results/Tests/QSA-POLY1305-BINSEC-001.json) | 1 | Verified: 1 |
| [QSA-POLY1305-BMC-001](Results/Tests/QSA-POLY1305-BMC-001.json) | 1 | Verified: 1 |
| [QSA-POLY1305-FUNC-001](Results/Tests/QSA-POLY1305-FUNC-001.json) | 26 | PASS: 26 |
| [QSA-POLY1305-FUNC-002](Results/Tests/QSA-POLY1305-FUNC-002.json) | 26 | PASS: 26 |
| [QSA-POLY1305-STATE-001](Results/Tests/QSA-POLY1305-STATE-001.json) | 26 | PASS: 26 |

### Timing and selected verification

| Target label | Executions | Samples | Maximum absolute t | Recorded disposition |
| --- | --- | --- | --- | --- |
| stream 64 | 5 | 5,248,845 | 2.935760 | no timing difference detected |
| poly 17 | 5 | 5,248,845 | 2.420940 | no timing difference detected |
| aead 17 | 5 | 5,248,845 | 2.574657 | no timing difference detected |
| stream 8320 | 3 | 3,149,307 | 2.444701 | no timing difference detected |
| poly 8320 | 3 | 3,149,307 | 1.947766 | no timing difference detected |

| Verification target | Result | Successful / recorded properties |
| --- | --- | --- |
| QSA-CHACHA-BMC-001 | verified | 4670/4670 |
| QSA-POLY1305-BMC-001 | verified | 4447/4447 |
| QSA-AEAD-BMC-001 | verified | 4670/4670 |
| QSA-CHACHA-BINSEC-001 | verified | Relational/selected model |
| QSA-POLY1305-BINSEC-001 | verified | Relational/selected model |
| QSA-AEAD-BINSEC-001 | verified | Relational/selected model |

The measured target outcomes are separate from synthetic measurement controls; the registered models and sample conditions delimit their interpretation.

## 5. Technical assessment

The standardized 256-bit ChaCha20-Poly1305 construction uses RFC 8439 as its design basis. The 128-bit legacy profile is a distinct compatibility construction. Preserve nonce uniqueness, counter bounds and one-time Poly1305 key requirements. Reference, lifecycle, timing and selected formal results characterize the evaluated interfaces, operations and backend configurations. Expanded standards vectors, semantic review and dependency reconciliation remain acceptance obligations.

## 6. Evidence and reproduction

Use the [immutable workflow](https://github.com/QRCS-CORP/QSC/blob/f81cb304d64678a080aab9c2e701096a9c87d572/.github/workflows/assurance-chacha-poly1305.yml) and its original source, harnesses, configurations and toolchain. [Applicability](Results/applicability.json) and [dependency register](Results/dependency-map.json) delimit the claims. [SHA-256 manifest](SHA256SUMS) covers this component delivery.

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
