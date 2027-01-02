# AES encryption modes and authenticated encryption

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/AES/Results/README.md) · [Results](../../Assurance/Components/AES/Results/current-qualification.json) · [Assessment](#4-final-technical-security-assessment)

**All 764 release and sanitizer group executions passed across 11 compiler and implementation profiles.** The extended checks covered both authentication options for HBA-256.

AES encrypts fixed-size blocks. The selected mode determines how a caller processes a longer message and, in authenticated modes, checks whether it changed.

[Qualification decision](../../Assurance/qualification-status.json#L44) · Automated checks accepted for the measured builds.

## 1. Qualification scope

The review covered AES-128 and AES-256 in ECB, direct and PKCS#7-padded CBC, CTR with big-endian and little-endian counters, and GCM including truncated tags. HBA-256 used either KMAC or HKDF with HMAC-SHA256.

| QSA-03 | Evaluated configuration |
|---|---|
| Revisions | Production [59c71450](https://github.com/QRCS-CORP/QSC/commit/59c71450e00eb0d336fd5fe373176447df57e377) · Qualification [1a46e3ef](https://github.com/QRCS-CORP/QSC/commit/1a46e3ef649212280127b6856efc821c581a1b43) |
| Platforms and builds | The compiler and hardware profiles covered GCC, Clang and MSVC, with scalar, AES-NI, VAES-256, VAES-512 and ARM AES implementations where available. |

The [earlier measurements](../../Assurance/Components/AES/Results/results.json) belong to [9f152147](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880). They remain available for comparison and are excluded from the current totals.

## 2. How the review evaluated the implementation

Independent references checked ciphertext, counter progression and authentication tags. Round trips checked recovery, while invalid padding, altered authentication inputs and associated data limits exercised rejection paths. The review applied separate criteria to the QSC little-endian counter and HBA modes.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Current qualification | All 6 workflows and 26 jobs completed. The 28 core and 736 extended group executions all passed. |
| Timing measurements | None of the 58 production measurements crossed the detection threshold of 10. The largest absolute t-statistic was 3.621476. All 18 controls qualified. |
| Bounded C verification | CBMC verified 8 distinct production targets within the recorded input and loop bounds. |
| Compiled code | BINSEC verified the selected control flow and memory address properties for 8 distinct scalar targets at the specified public lengths. |

## 4. Final technical security assessment

The evidence supports the tested mode behaviour and authentication checks across the listed implementations. Timing and binary checks address particular operations and public inputs, so their conclusions apply only under the recorded conditions.

The current counts exclude earlier campaigns. Wider review of compiled behaviour and confirmation that dependent code matches the qualified configurations remain open.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/AES/README.md) · [Technical analysis](../../Assurance/Components/AES/Analysis/README.md) · [Coverage](../../Assurance/Components/AES/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/AES/Results/README.md) · [Results](../../Assurance/Components/AES/Results/current-qualification.json) · [Historical artifact register](../../Assurance/Components/AES/Results/artifacts.json) · [Historical archives](../../Assurance/Common/Reports/StatusReconciliation/aes-archive-retention.json) |
| Which conclusions apply? | [Claims](../../Assurance/Components/AES/Results/claims.json) · [Method applicability](../../Assurance/Components/AES/Results/applicability.json) · [Dependencies](../../Assurance/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
