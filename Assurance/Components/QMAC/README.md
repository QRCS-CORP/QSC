# QMAC cryptographic assurance and verification evidence

QMAC authenticates a message that may arrive in several pieces. An application should obtain the same tag for identical inputs even when its read boundaries change.

All 28 jobs and 78 named groups passed. The comparison checked the computed tag bytes and the arithmetic used to produce them. The implementation observations cover the measured builds. The Lean report separately identifies the input and nonce conditions for its conclusions.

[Methods, results and conclusion](../../../Assurance-Reports/Components/QMAC.md) · [Qualification decision](../../qualification-status.json#L655)

**Campaign:** QSA-05C | **Disposition:** registered implementation qualification evidence consolidated.

[QSC assurance overview](../../README.md) | [Machine-readable results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md) | [Design basis](Design/README.md)

## Qualification summary

QMAC polynomial message authenticator: 28/28 shared campaign jobs successful; retained scoped evidence. Evaluated scope: QMAC 256-bit field multiplication and full-width tags, cSHAKE256-derived subkeys, framing, native scalar and accelerated paths and selected scalar formal targets.

| Measurement | Outcome |
|---|---:|
| Successful jobs | 28 |
| Intended jobs | 28 |
| Primary archives | 28 |
| Current archives | 28 |
| Superseded archives | 0 |
| Github digest matches | 28 |
| Internal manifest entries verified | 554 |
| Stable test ids | 21 |
| Indexed execution records | 119 |
| Timing target profile executions | 6 |
| Maximum recorded target absolute t | 3.2821273398093886 |
| Selected formal target executions | 4 |

Individual [test records](Results/README.md) preserve the original observations, exact profiles and archive members. Controls and superseded attempts remain distinct from current target outcomes.

## 1. Technology and implementation

QMAC is a full-width polynomial authenticator with 256-bit field multiplication and cSHAKE256-derived subkeys. Its qualification covers field arithmetic, framing and state contracts.

QMAC 256-bit field multiplication and full-width tags, cSHAKE256-derived subkeys, framing, native scalar and accelerated paths and selected scalar formal targets.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46). Executed assurance revision: [fd40722c5a0a4ca3cd10813a0e35e19ec2455133](https://github.com/QRCS-CORP/QSC/commit/fd40722c5a0a4ca3cd10813a0e35e19ec2455133). [Original workflow run](https://github.com/QRCS-CORP/QSC/actions/runs/49204590042).

## 2. Test methodology and acceptance criteria

Field and reference comparisons, state lifecycle, statistical timing, bounded and relational checks, mathematical modulus and fold verification, fuzzing, threading and performance.

Individual records identify completed observations, expected controls and the applicable analytical methods.

## 3. Execution environment

Recorded successful job labels include `preflight`, `design`, `binsec`, `cbmc`, `gcc-scalar`, `gcc-arm-scalar`, `gcc-avx2`, `gcc-avx512`, `clang-pclmul`, `gcc-arm`, `clang-avx512`, `clang-arm`, `clang-avx2`, `msvc-scalar`, `gcc-pclmul`, `clang-arm-scalar`, `clang-scalar`. The [execution register](Results/README.md) locates precise settings and revisions.

## 4. Results by discipline

The current named-group register records 78 passing group executions. Dynamic records marked executed and review pending are retained separately from verified formal targets.

| Test ID | Indexed executions | Recorded outcomes (all attempts) |
|---|---|---|
| [QSA-QMAC-BINSEC-001](Results/Tests/QSA-QMAC-BINSEC-001.json) | 1 | Verified: 1 |
| [QSA-QMAC-BINSEC-002](Results/Tests/QSA-QMAC-BINSEC-002.json) | 1 | Verified: 1 |
| [QSA-QMAC-BMC-001](Results/Tests/QSA-QMAC-BMC-001.json) | 1 | Verified: 1 |
| [QSA-QMAC-BMC-002](Results/Tests/QSA-QMAC-BMC-002.json) | 1 | Verified: 1 |
| [QSA-QMAC-CT-001](Results/Tests/QSA-QMAC-CT-001.json) | 3 | No timing difference detected: 3 |
| [QSA-QMAC-CT-002](Results/Tests/QSA-QMAC-CT-002.json) | 3 | No timing difference detected: 3 |
| [QSA-QMAC-DES-001](Results/Tests/QSA-QMAC-DES-001.json) | 1 | recomputed: 1 |
| [QSA-QMAC-FIELD-001](Results/Tests/QSA-QMAC-FIELD-001.json) | 26 | PASS: 26 |
| [QSA-QMAC-FUNC-001](Results/Tests/QSA-QMAC-FUNC-001.json) | 26 | PASS: 26 |
| [QSA-QMAC-FUZZ-001](Results/Tests/QSA-QMAC-FUZZ-001.json) | 1 | Executed; review pending: 1 |
| [QSA-QMAC-STATE-001](Results/Tests/QSA-QMAC-STATE-001.json) | 26 | PASS: 26 |
| [QSA-QMAC-THREAD-001](Results/Tests/QSA-QMAC-THREAD-001.json) | 1 | Executed; review pending: 1 |

### Timing and selected verification

| Target label | Executions | Samples | Maximum absolute t | Recorded disposition |
| --- | --- | --- | --- | --- |
| field update | 3 | 3,149,307 | 2.037923 | no timing difference detected |
| complete tag | 3 | 3,149,307 | 3.282127 | no timing difference detected |

| Verification target | Result | Successful / recorded properties |
| --- | --- | --- |
| QSA-QMAC-BMC-001 | verified | 5933/5933 |
| QSA-QMAC-BMC-002 | verified | 6156/6156 |
| QSA-QMAC-BINSEC-001 | verified | Relational/selected model |
| QSA-QMAC-BINSEC-002 | verified | Relational/selected model |

The measured target outcomes are separate from synthetic measurement controls; the registered models and sample conditions delimit their interpretation.

## 5. Technical assessment

The independent field model establishes irreducibility of the specified modulus and verifies the linear fold model in its mathematical scope. This is separate from native implementation equivalence and the full MAC security argument. The polynomial-root argument depends on the specified framing, key derivation, nonce discipline and verification assumptions. Formal-paper reconciliation, complete semantic review and upstream dependency acceptance remain open.

## 6. Evidence and reproduction

Use the [immutable workflow](https://github.com/QRCS-CORP/QSC/blob/fd40722c5a0a4ca3cd10813a0e35e19ec2455133/.github/workflows/assurance-qmac.yml) and its original source, harnesses, configurations and toolchain. [Applicability](Results/applicability.json) and [dependency register](Results/dependency-map.json) delimit the claims. [SHA-256 manifest](SHA256SUMS) covers this component delivery.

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
