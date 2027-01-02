# Binary encodings, ASN.1 and object identifiers

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/Encoding/Results/README.md) · [Results](../../Assurance/Components/Encoding/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**QSC reproduced the expected encoded bytes and decoded values for the selected fixtures.** A separate bounded check verified the production Base64 sizing contract for public lengths from 0 through 64 bytes.

Encoding routines translate between stored or transmitted bytes and application values. The checks compared both the exact output bytes and the values a reader recovered.

[Qualification decision](../../Assurance/qualification-status.json#L1019) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The review covers Base64, hexadecimal, PEM, selected BER and DER forms of ASN.1 data and 73 object identifier entries. These formats carry certificate, key and protocol data.

| QSA-11A | Evaluated configuration |
|---|---|
| Revisions | Production [71c7cb2e](https://github.com/QRCS-CORP/QSC/commit/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef) · Native profiles [7e9a6dd8](https://github.com/QRCS-CORP/QSC/commit/7e9a6dd849d60a41079c2b4ab81b399c96ed6ab3) · Regression [293abad4](https://github.com/QRCS-CORP/QSC/commit/293abad498ea27d3560059e21a9f3718e3f6453e) · Fixtures and CBMC [3ed8e27b](https://github.com/QRCS-CORP/QSC/commit/3ed8e27b28d09a484c69eb7a58d2472c0c139d30) · Lifecycle [a084e464](https://github.com/QRCS-CORP/QSC/commit/a084e46453ddfeaeb524c2a9e24bf767e6a9b9f0) |
| Platforms and builds | The original matrix included Linux x64 GCC and Clang, Windows x64 MSVC and macOS ARM64 Apple Clang. Linux GCC used P1, P3 and P5 configurations. The retained regression profiles cover Linux and Windows. |

## 2. How the review evaluated the implementation

Fixed inputs checked that encoding followed by decoding restored the original bytes. Linux profiles also compared results with OpenSSL 3.0.13 to check agreement with an independent implementation under the same format rules.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Codec regression | The original matrix recorded 70 passing group executions across nine profiles. Eight retained regression profiles contributed 63 passing group executions. |
| Independent reference | [QSA-11A-OPENSSL-001](../../Assurance/Components/Encoding/Results/Tests/QSA-11A-OPENSSL-001.json) passed on seven original and seven regression Linux profiles. |
| Public fixtures | Each of three GCC builds exercised 64 Base64 and 64 hexadecimal round trips. The 384 executions include repeated inputs across builds. |
| Capacity | [QSA-11A-CBMC-001](../../Assurance/Components/Encoding/Results/Tests/QSA-11A-CBMC-001.json) discharged 5,059 of 5,059 tool properties at unwind bound 12. A separate abstract capacity model covered 18,513 cases. |
| Joint coverage | The shared encoding and X.509 GCC record reached 7,617 of 14,960 lines and 4,743 of 13,483 branches across 28 source files. |

## 4. Final technical security assessment

The selected representations agree with the expected byte sequences, and the bounded C result establishes the sizing relation within its stated range. Certificate consumers can reuse that result for the matching codec operation and input domain.

Complete DER canonicality, unmeasured tags and lengths, parser fuzzing, wider static and bounded analysis, secret handling where applicable and acceptance of the matching memory and integer services remain open.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/Encoding/README.md) · [Technical analysis](../../Assurance/Components/X509/Analysis/README.md) |
| Where are the original observations? | [Test index](../../Assurance/Components/Encoding/Results/README.md) · [Results](../../Assurance/Components/Encoding/Results/results.json) |
| Recorded runs | [50131785530](https://github.com/QRCS-CORP/QSC/actions/runs/50131785530) · [50144276912](https://github.com/QRCS-CORP/QSC/actions/runs/50144276912) · [50144277075](https://github.com/QRCS-CORP/QSC/actions/runs/50144277075) · [50154469535](https://github.com/QRCS-CORP/QSC/actions/runs/50154469535) · [50156756060](https://github.com/QRCS-CORP/QSC/actions/runs/50156756060) |
| Which conclusions apply? | [Claims](../../Assurance/Components/Encoding/Results/claims.json) · [Method applicability](../../Assurance/Components/Encoding/Results/applicability.json) · [Dependencies](../../Assurance/Components/Encoding/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
