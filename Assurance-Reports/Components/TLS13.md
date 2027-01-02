# TLS 1.3 authenticated transport

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/TLS13/Results/README.md) · [Results](../../Assurance/Components/TLS13/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**QSC established authenticated TLS 1.3 connections and exchanged application data with OpenSSL in both client and server roles.** All 184 native cases passed in each of ten build profiles.

TLS 1.3 lets a client and server agree on a protected connection. The review checked both the decisions made during the handshake and what each peer received after sending application data.

[Qualification decision](../../Assurance/qualification-status.json#L1073) · Execution evidence accepted for publication.

## 1. Qualification scope

The native suite covers handshake negotiation, key derivation, certificate checks, mutual authentication, record protection, key updates, session tickets and resumption. It also exercises selected classical, post-quantum and hybrid key establishment and signature operations.

| QSA-12 | Evaluated configuration |
|---|---|
| Revisions | Production [14d2dc39](https://github.com/QRCS-CORP/QSC/commit/14d2dc39f796b82a447325c2654658ba543cba12) · Last execution [9ebc79dc](https://github.com/QRCS-CORP/QSC/commit/9ebc79dc2c91ca54581445148e1383d88d6ece7f) · Source comparison [05ca9fa8](https://github.com/QRCS-CORP/QSC/commit/05ca9fa8ac6eec1c81525eddfb14c794e1694f7c) |
| Platforms and builds | Linux, Windows and macOS ARM64 profiles used GCC, Clang, MSVC and Apple Clang. The matrix included baseline and AVX2 builds, coverage, memory and undefined behaviour checks, and a separate thread instrumentation profile. |

## 2. How the review evaluated the implementation

OpenSSL 3.5.5 acted as the independent peer on Linux loopback. Each selected configuration had to complete authentication and transfer application data in both QSC roles.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Native regression | The 37 stages contained 184 distinct cases. All 1,840 native executions passed across ten profiles. |
| Independent interoperability | Seven executions passed across six distinct role and profile combinations, including one repeated client baseline. The three pairings used AES-128-GCM with P-256, AES-256-GCM with P-384 and ChaCha20-Poly1305 with X25519. |
| Instrumentation | The measured runs reported no address, undefined behaviour, leak or thread diagnostics. The supplemental builds reported no TLS-specific compiler diagnostics. |
| Control flow | The GCC coverage record for 20 files estimates 7,373 of 9,624 executable lines reached, 4,778 of 6,065 branches reached and 2,816 of 6,065 branch outcomes taken. |
| Dependency identity | All 223 selected source and header files matched across 17 upstream groups. |

## 4. Final technical security assessment

The independent exchanges corroborate the native TLS results for the three negotiated configurations. The post-quantum and hybrid results concern native operations and carry a different scope from the OpenSSL connections.

Extended acceptance remains open for AVX-512 eligibility and execution, dedicated robustness checks, bounded and protocol-model verification, TLS-specific timing and binary analysis, uncovered paths and configuration-matched dependency acceptance.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/TLS13/README.md) · [Technical analysis](../../Assurance/Components/TLS13/Analysis/README.md) · [Coverage](../../Assurance/Components/TLS13/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/TLS13/Results/README.md) · [Results](../../Assurance/Components/TLS13/Results/results.json) · [Artifact register](../../Assurance/Components/TLS13/Results/artifacts.json) |
| Which conclusions apply? | [Claims](../../Assurance/Components/TLS13/Results/claims.json) · [Method applicability](../../Assurance/Components/TLS13/Results/applicability.json) · [Dependencies](../../Assurance/Components/TLS13/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
