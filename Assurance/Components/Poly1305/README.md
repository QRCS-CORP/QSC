# Poly1305 message authentication assurance

Poly1305 produces an authentication tag for a message under a one-time key. The standalone interface can be checked separately from a cipher that uses it for records.

The functional and state checks recorded 78 passing standalone group executions within the shared ChaCha campaign. The 78 executions are included in the combined campaign. The application remains responsible for the required key usage.

[Methods, results and conclusion](../../../Assurance-Reports/Components/Poly1305.md) · [Qualification decision](../../qualification-status.json#L606)

QSA-16 evaluates Poly1305 as a standalone authenticator and as part of the shared ChaCha20-Poly1305 AEAD campaign. The RFC 8439 one-time key and nonce requirements govern the standard design.

[Shared qualification report](../ChaCha/README.md) | [Individual test records](../ChaCha/Results/README.md) | [Primary evidence](../ChaCha/Results/artifacts.json) | [Technical assessment](../ChaCha/Analysis/README.md) | [QSC assurance overview](../../README.md).

The shared implementation qualification evidence covers the evaluated Poly1305 interfaces and profiles. Shared campaign counts are not duplicated.

## Qualification summary

QSA-16 completed 29/29 intended jobs in the shared campaign. Poly1305's three registered native functional/state groups each passed all 26 indexed executions. Shared ChaCha and AEAD results are not additional Poly1305-only counts.

## 1. Technology and implementation

Poly1305 is a polynomial authenticator with a 128-bit tag. Qualification evaluates its standalone operation and use with ChaCha20 under RFC 8439 one-time-key requirements.

## 2. Test methodology and acceptance criteria

Standalone functional/state tests, selected timing screens, bounded and relational models and performance measurements. Shared AEAD tests evaluate composition separately.

## 3. Execution environment

Recorded successful job labels include `gcc-avx512`, `gcc-arm`, `clang-avx2`, `clang-arm`, `clang-arm-scalar`, `msvc-scalar`, `clang-scalar`, `clang-avx512`, `clang-avx`, `gcc-scalar`, `preflight`, `gcc-avx2`, `gcc-avx`, `binsec`, `gcc-arm-scalar`, `cbmc`. The [execution register](../ChaCha/Results/README.md) locates precise settings and revisions.

## 4. Results by discipline

| Test ID | Indexed executions | Recorded outcomes (all attempts) |
|---|---|---|
| [QSA-16-CT-POLY-17](../ChaCha/Results/Tests/QSA-16-CT-POLY-17.json) | 5 | No timing difference detected: 5 |
| [QSA-16-CT-POLY-8320](../ChaCha/Results/Tests/QSA-16-CT-POLY-8320.json) | 3 | No timing difference detected: 3 |
| [QSA-POLY1305-BINSEC-001](../ChaCha/Results/Tests/QSA-POLY1305-BINSEC-001.json) | 1 | Verified: 1 |
| [QSA-POLY1305-BMC-001](../ChaCha/Results/Tests/QSA-POLY1305-BMC-001.json) | 1 | Verified: 1 |
| [QSA-POLY1305-FUNC-001](../ChaCha/Results/Tests/QSA-POLY1305-FUNC-001.json) | 26 | PASS: 26 |
| [QSA-POLY1305-FUNC-002](../ChaCha/Results/Tests/QSA-POLY1305-FUNC-002.json) | 26 | PASS: 26 |
| [QSA-POLY1305-PERF-001](../ChaCha/Results/Tests/QSA-POLY1305-PERF-001.json) | 12 | Recorded: 12 |
| [QSA-POLY1305-STATE-001](../ChaCha/Results/Tests/QSA-POLY1305-STATE-001.json) | 26 | PASS: 26 |

Standalone timing records report no detected timing difference under the measured conditions; the selected bounded and relational records report verified. Measurement controls are recorded separately.

### Timing and selected verification

| Target label | Executions | Samples | Maximum absolute t | Recorded disposition |
| --- | --- | --- | --- | --- |
| poly 17 | 5 | 5,248,845 | 2.420940 | no timing difference detected |
| poly 8320 | 3 | 3,149,307 | 1.947766 | no timing difference detected |

| Verification target | Result | Successful / recorded properties |
| --- | --- | --- |
| QSA-POLY1305-BMC-001 | verified | 4447/4447 |
| QSA-POLY1305-BINSEC-001 | verified | Relational/selected model |

The measured target outcomes are separate from synthetic measurement controls; the registered models and sample conditions delimit their interpretation.

## 5. Technical assessment

The standalone functional/state and selected model results support the registered Poly1305 contracts. RFC 8439 governs the standard composition, including one-time authentication key use. Broader semantic and dependency acceptance remains subject to the shared assessment.

## 6. Evidence and reproduction

| Resource | Content |
| --- | --- |
| [Execution evidence](../ChaCha/Results/README.md) | Stable test records and runner provenance |
| [Technical assessment](../ChaCha/Analysis/README.md) | Assessment and acceptance disposition |
| [Structured results](../ChaCha/Results/results.json) | Machine-readable outcomes |
| [Claims](../ChaCha/Results/claims.json) | Evidence-backed claims |
| [Coverage](../ChaCha/Results/coverage.json) | Measured coverage scope |
| [Applicability](../ChaCha/Results/applicability.json) | Qualified scope and conditions |
| [Primary evidence](../ChaCha/Results/artifacts.json) | Original artifacts and provenance |
| [Dependencies](../ChaCha/Results/dependency-map.json) | Dependency conditions and identity |
| [Component manifest](SHA256SUMS) | Component integrity |
| [Global manifest](../../SHA256SUMS) | Assurance integrity |
