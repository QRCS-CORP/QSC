# QSC cryptographic assurance

**QRCS evaluated 34 subjects in the QSC library and checked 144 mathematical statements in Lean 4.** The component reports explain how the implementations performed on the recorded builds. The proofs explain which properties hold throughout the models and which security guarantees depend on assumptions. The [release review](Reviews/ReleaseQualification.md) records acceptance for publication and the work still open for broader release approval.

[Library guide](../README.md) · [Component reports](#component-reports) · [Lean 4 proofs](Lean4/README.md) · [How to read the evidence](Methods.md) · [Machine-readable records](#evidence-registers)

## How to read a qualification decision

The [34 registered subjects](Reviews/StatusReconciliation.md) have completed their recorded campaigns. For an integration decision, start with the operation, find the measured build and check the limits in the final assessment. The [technical release decision](Reviews/ReleaseQualification.md) remains pending for the library as a whole.

| Reader’s question | Where the evidence answers it |
|---|---|
| Did an implementation return the expected bytes or reject the wrong input? | Each [component report](#component-reports) identifies its procedure, measured result and technical conclusion. The [test catalogue](../Assurance/index.json) resolves 1,247 test identifiers. |
| Did two independent implementations communicate? | The [TLS 1.3 report](Components/TLS13.md) separates seven OpenSSL exchanges from 1,840 native executions. The [X.509 report](Components/X509.md) identifies the certificate policy used in the checks. |
| What holds for every input allowed by a mathematical model? | The [Lean 4 directory](Lean4/Evidence.md) distinguishes 112 exact statements and 32 statements that depend on assumptions. |
| Which results apply to a release candidate? | The [source review](Reviews/ImplementationReview.md) and [qualification register](../Assurance/qualification-status.json) identify the source and configuration that produced each observation. |

The [methods guide](Methods.md) also explains how to read the original [native platform](../docs/pdf/qsc_technical_qualification_report_2026-11-06.pdf) and [ACVTS Demo](../docs/pdf/qsc_acvts_qualification_report.pdf) reports. Those campaigns have their own populations and dates.

## What can an application rely on?

A useful distinction for a developer is what happens when a message arrives in pieces. **QMAC allows arbitrary message partitions.** A sender and receiver can split the same message differently and still derive the same tag from identical inputs. **RCS and CSX require agreement on the record schedule.** With RCS, sending 32 bytes in one call consumes one counter. Sending one byte and then 31 consumes two. The parties also need to agree on authentication checkpoints.

| Design report | What Lean established | What the application or security argument supplies |
|---|---|---|
| [QMAC](Lean4/QMAC.md) | Field arithmetic, message encoding and streaming lead to the specified tag. | Issue one tag per nonce under a key, verify the full tag and account for the security of key derivation. |
| [SCB](Lean4/SCB.md) | Workspace placement, byte counts, state transitions and output length follow the specified algorithm. | The output bound uses a uniform secret seed and ideal functions. Password selection calls for a separate assessment. |
| [RCS](Lean4/RCS.md) | Four profiles recover the original bytes under matching schedules and separate the cipher and authentication key ranges. | Reserve disjoint counter ranges, prevent replay and hold plaintext until tag verification. Select the appropriate fresh or continuing context guarantee. |
| [CSX](Lean4/CSX.md) | Both round profiles recover data under matching schedules and implement the specified key and record layouts. | Keep the profiles in separate key domains. Enforce counter, replay and plaintext release rules. |

Of the 144 registered statements, **112 are exact and 32 are conditional**. The [proof directory](Lean4/Evidence.md) links each statement to its Lean declaration, review and run. The [shared functions](Lean4/Primitives.md), [integration results](Lean4/Integration.md) and [security framework](Lean4/Quantitative.md) explain how the arguments fit together. The [QMAC derivation proof](Lean4/KeccakSecurity.md) identifies the two comparisons required to quantify the effect of key derivation. The [SCB security proof](Lean4/ScbSecurity.md) accounts for the same Keccak permutation in generation and in the observer’s public queries. The [RCS security proof](Lean4/RcsSecurity.md) distinguishes fresh records from continuing checkpoint histories when cSHAKE and KMAC share Keccak. The [CSX security proof](Lean4/CsxSecurity.md) links that shared Keccak model to the separate keystream estimates for CSX-512/20 and CSX-512/40. A security-bit rating would require quantitative support for the remaining assumptions. The mathematical proofs do not establish equivalence of every C implementation to the models.

## Component reports

Each report starts with the principal result and identifies the configuration, method, measurements and technical judgment. Use the original records linked from the report to check a specific revision. The [qualification summary](Reviews/StatusReconciliation.md) compares all 34 subjects and identifies shared campaigns.

### Encryption and authentication

| Implementation reports | Questions addressed |
|---|---|
| [AES](Components/AES.md) | Which modes and accelerated implementations passed the current qualification? |
| [RCS](Components/RCS.md) and [CSX](Components/CSX.md) | How did the independent record comparisons, state checks and compiled targets perform? |
| [ChaCha](Components/ChaCha.md) and [Poly1305](Components/Poly1305.md) | Which stream, one-time authentication and combined record paths were exercised? |
| [QMAC](Components/QMAC.md) | How were the field operations, full tags and update boundaries checked? |

### Hashing, derivation and random generation

| Implementation reports | Questions addressed |
|---|---|
| [SHA-3](Components/SHA3.md), [SHAKE](Components/SHAKE.md), [cSHAKE](Components/CSHAKE.md) and [KMAC](Components/KMAC.md) | How do hashing, stream continuation, customization and authentication use the [shared Keccak implementation](Components/Keccak.md)? |
| [SHA-2](Components/SHA2.md), [HMAC](Components/HMAC.md), [HKDF](Components/HKDF.md) and [PBMAC1](Components/PBMAC1.md) | Which digest, key length, derivation and password-based authentication cases matched the references? |
| [SCB](Components/SCB.md) | How did the two profiles handle allocation, state retention and output generation? |
| [Entropy](Components/Entropy.md), [CSG](Components/CSG.md), [HCG](Components/HCG.md) and [SecureRandom](Components/SecureRandom.md) | Which provider, generator, cache and concurrent operations were checked? |

### Public keys and signatures

| Implementation reports | Questions addressed |
|---|---|
| [ML-KEM](Components/ML-KEM.md), [FrodoKEM](Components/FrodoKEM.md) and [HQC](Reviews/HQCNativeQualification.md) | Which encapsulation, agreement and rejection cases ran for each parameter set? |
| [ML-DSA](Components/ML-DSA.md) and [SLH-DSA](Components/SLH-DSA.md) | How do signing and verification outcomes compare with the recorded external fixtures? |
| [Prime-field curves](Components/ECC-P.md) and [Montgomery and Edwards curves](Components/ECC-Edwards.md) | Which agreement, signature and arithmetic operations have independent or bounded checks? |

### Transport, encoding and system services

| Implementation reports | Questions addressed |
|---|---|
| [TLS 1.3](Components/TLS13.md) | Which handshakes and records were exercised with QSC and OpenSSL peers? |
| [Encoding and ASN.1](Components/Encoding.md) and [X.509](Components/X509.md) | Which parsing, sizing, certificate and key-lifecycle decisions were checked? |
| [Utilities](Components/Utilities.md) and [system utilities](Components/SystemUtilities.md) | Which memory, integer, collection, file and platform services were evaluated? |
| [Threading](Components/Threading.md) and [networking](Components/Networking.md) | What evidence supports event disposal, object ownership and socket handling? |
| [Hardware providers](Components/HardwareProviders.md) | What do the registered software-token and provider results establish about the interface? |

## Library-wide reviews

| Review | Decision it supports |
|---|---|
| [Technical security assessments](Reviews/TechnicalSecurity.md) | How to relate a design claim to a particular implementation and use case |
| [Implementation review](Reviews/ImplementationReview.md) | Which source files correspond to qualified revisions |
| [Coverage review](Reviews/CoverageReconciliation.md) | Which functions, lines and branches ran in each measured build |
| [Analytical review](Reviews/AnalyticalReview.md) | Which source, timing and machine-code properties the selected methods address |
| [Design and protocol review](Reviews/DesignProtocolReview.md) | Which security objectives depend on composition, parameters or caller behavior |
| [Qualification and evidence retention](Reviews/StatusReconciliation.md) | How decisions changed across revisions and which original artifacts remain available |
| [Release qualification](Reviews/ReleaseQualification.md) | What QRCS accepted for publication and what remains open for release |

## Evidence registers

The 22 December 2026 [qualification register](../Assurance/qualification-status.json) identifies 34 subjects. The [test index](../Assurance/index.json) contains 1,247 stable identifiers. The [claim register](../Assurance/claims.json) tracks 291 claims, the [applicability register](../Assurance/applicability.json) records 308 method decisions and the [dependency map](../Assurance/dependency-map.json) identifies 92 relationships. These counts describe different parts of the same evidence base.

The interpretive reports here accompany the [original evidence catalogue](../Assurance/README.md). The original reports, archived observations and [checksum manifest](../Assurance/SHA256SUMS) retain their recorded identities. The Lean 4 reports link to the [proofs through QSA-LEAN-12](https://github.com/QRCS-CORP/QSC/tree/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4), the [QSA-LEAN-13 record](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/KeccakSecurity/Results/evidence-review.json), the [QSA-LEAN-14 record](https://github.com/QRCS-CORP/QSC/blob/a323af2cd37147e65c5edb9b07bd934aa48469dc/Assurance/Common/Toolchain/Lean4/ScbSecurity/Results/evidence-review.json), the [QSA-LEAN-15 record](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/RcsSecurity/Results/evidence-review.json) and the [QSA-LEAN-16 record](https://github.com/QRCS-CORP/QSC/blob/5acdf8b172bc7d9377343717dc8be69d466cc8c8/Assurance/Common/Toolchain/Lean4/CsxSecurity/Results/evidence-review.json). Earlier reviews retain their own dates, scope and decisions.

## Checking this edition

From the repository root of a checkout that preserves Git line endings, `sha256sum -c Assurance-Reports/SHA256SUMS` checks the reader guides, project README and the digest of the technical catalogue’s checksum file. The [technical catalogue](../Assurance/README.md#integrity-and-publication-status) explains how to verify the evidence it lists. These checks read existing files and start no qualification jobs.
