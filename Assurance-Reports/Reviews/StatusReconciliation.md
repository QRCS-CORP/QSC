# Qualification decisions and evidence retention

[QSC assurance](../README.md) · [Qualification register](../../Assurance/qualification-status.json) · [Release decision](ReleaseQualification.md)

**The published QSC catalogue covers 34 subjects, 1,247 stable test identifiers and 291 claims.** The register also records 308 decisions about which methods apply and 92 dependency relationships. The evidence identifies what ran, which properties the review established and where wider acceptance still requires work.

The figures refer to the [22 December 2026 review at 4b053af](https://github.com/QRCS-CORP/QSC/tree/4b053af24fd9ca130bfd23b4caa721748767158b/Assurance). The [Lean 4 reports](../Lean4/README.md) describe the subsequent design proofs. Their statement counts are separate from the implementation test index.

A developer selecting a build needs both the result and the decision it supports. The table below groups the 34 subjects by decision. The subsequent tables explain which operations were measured and which questions remain.

All registered campaigns are complete within their recorded scope. Dedicated campaigns for Classic McEliece and Falcon remain deferred outside the 34-subject register.

## What the qualification decisions mean

| Decision recorded in the register | Subjects | Practical meaning |
|---|---:|---|
| Automated qualification accepted | 1 | AES met the criteria for the measured automated checks. |
| Construction and platform scope accepted | 4 | SHA-3, SHAKE, cSHAKE and KMAC met the recorded family criteria. |
| Native functional qualification complete | 2 | FrodoKEM and HQC completed native campaigns. Extended acceptance remains open. |
| Scoped execution evidence accepted for publication | 1 | TLS 1.3 has documented functional and interoperability results for the evaluated profiles. |
| Component evidence integrated | 26 | The catalogue incorporates the measured results. Additional engineering decisions remain for the wider properties and configurations identified in the component reports. |

A job is one execution environment. A named group can run in several jobs, and a group can exercise many cases. Family totals below count shared work once. Each linked report gives the applicable configurations and the material conditions for relying on the results.

## Symmetric encryption and authentication

| Component | Execution evidence | What to examine for the intended use |
|---|---|---|
| [AES](../Components/AES.md) · QSA-03 | 26 of 26 jobs and 764 of 764 groups passed. All 58 timing targets fell below threshold. | Eight source targets and eight binary targets were verified. Wider conclusions depend on the exact compiled paths and dependencies. |
| [RCS](../Components/RCS.md) · QSA-04 | 26 profiles, 260 named groups and 200,000 fuzz executions | The record includes 38,838 successful bounded property checks, four binary targets and nine solver obligations. Match the round profile, record schedule and counter ranges. |
| [CSX](../Components/CSX.md) · QSA-05A | 42 of 42 jobs, 22 profiles, 220 groups and 200,000 fuzz executions | The record includes 19,344 successful bounded property checks and two binary targets. The 20-round and 40-round keystreams have separate assumptions. |
| [SCB](../Components/SCB.md) · QSA-05B | 30 of 30 jobs and 104 passing groups | Twenty timing measurements across targets and profiles, three formal executions and a separate resource cost model support the documented generator behaviour. |
| [QMAC](../Components/QMAC.md) · QSA-05C | 28 of 28 jobs and 78 passing groups | Six timing and four formal executions complement the field arithmetic evidence. Check the nonce and verification contract for authentication. |
| [ChaCha](../Components/ChaCha.md) and [Poly1305](../Components/Poly1305.md) · QSA-16 | 29 of 29 shared jobs and 312 named groups, including 78 standalone Poly1305 executions | The shared campaign includes 21 timing and six formal executions. Poly1305 requires a one-time authentication key. |

## Hashing, derivation and randomness

| Component | Execution evidence | Interpretation |
|---|---|---|
| [SHA-3](../Components/SHA3.md), [SHAKE](../Components/SHAKE.md), [cSHAKE](../Components/CSHAKE.md) and [KMAC](../Components/KMAC.md) · QSA-01 | Across 18 shared profiles, the four subjects passed 492, 738, 369 and 820 groups respectively. | Timing and bounded source checks each covered 4, 7, 6 and 8 targets respectively. Binary checks covered 2, 7, 6 and 8. Check the selected backend before applying a result. |
| [SHA-2](../Components/SHA2.md), [HMAC](../Components/HMAC.md), [HKDF](../Components/HKDF.md) and [PBMAC1](../Components/PBMAC1.md) · QSA-02 | 39 of 39 shared jobs and 442 release and sanitizer groups | Family evidence includes independent references, parameter handling and lifecycle checks. Use the component report for the applicable API and cleanup paths. |
| [Entropy](../Components/Entropy.md) · QSA-06A/B | The shared campaign recorded 372 passing group executions, 12 unavailable cases and two inapplicable cases. No registered group failed. | Provider and fault-handling observations address the software path. Physical entropy estimates require separate measurements. |
| [CSG](../Components/CSG.md), [HCG](../Components/HCG.md) and [SecureRandom](../Components/SecureRandom.md) · QSA-06B | The same campaign checked generator reference outputs, state transitions, caching, range handling and synchronized generation. | Match the generator to the required SHAKE or HMAC configuration, entropy provider and lifecycle contract. |

## Key establishment and signatures

| Component | Execution evidence | Interpretation |
|---|---|---|
| [ML-KEM](../Components/ML-KEM.md) · QSA-07A | 32 of 32 jobs and 18,560 native cases | Two source and two binary targets were verified. Check which operations each target covers. |
| [FrodoKEM](../Components/FrodoKEM.md) · QSA-07B | 18 of 18 native jobs and 3,294 reference record executions | Native conformance and sanitizer measurements cover the recorded interfaces. The broader analytical work has a separate decision. |
| [HQC](HQCNativeQualification.md) · QSA-17B | 18 of 18 native jobs and 432 passing observations | Eight indexed tests trace to the original artifacts. The seeded regression uses a QSC reference. |
| [ML-DSA](../Components/ML-DSA.md) · QSA-08A | 29 of 29 jobs and 17,040 native cases | Two source and one binary target were verified. The selected codec timing scope is narrower than the complete signing operation. |
| [SLH-DSA](../Components/SLH-DSA.md) · QSA-08B | 29 of 29 jobs and 2,394 native cases | Two source and one binary target were verified alongside fixture, fuzz and timing results. |
| [Prime-field curves](../Components/ECC-P.md) and [Edwards and Montgomery curves](../Components/ECC-Edwards.md) · QSA-10A/B | 1,674 and 864 native groups respectively, with 324 and 144 independent comparisons | Both reports refer to the same 220 timing screens and 18 bounded solver obligations. Selected helper properties have a narrower scope than a full operation. |

The dedicated Classic McEliece and Falcon campaigns remain deferred.

## Protocols, certificates and infrastructure

| Component | Execution evidence | Interpretation |
|---|---|---|
| [Encoding](../Components/Encoding.md) and [X.509](../Components/X509.md) · QSA-11A/B | Encoding covered 70 original and 63 regression groups. X.509 covered 90 original and 80 regression groups. | The shared total of 10,118 successful bounded property checks includes selected capacity, lifecycle and erasure properties. Certificate trust decisions also depend on validation policy. |
| [TLS 1.3](../Components/TLS13.md) · QSA-12 | 1,840 functional cases and seven independent interoperability cases passed. | Check the negotiated configuration and upstream components before transferring an interoperability result. |
| [Utilities](../Components/Utilities.md) and [system utilities](../Components/SystemUtilities.md) · QSA-13A/B | 36 of 36 and 13 of 13 targets respectively | Memory, integer, resource and collection contracts depend on the selected platform, data widths and implementation. |
| [Threading](../Components/Threading.md) and [networking](../Components/Networking.md) · QSA-14A/B | 15 of 15 and 22 of 22 targets respectively | The reports identify the tested event, ownership, socket and readiness paths. Review cancellation and asynchronous lifetimes for the intended platform. |
| [Hardware providers](../Components/HardwareProviders.md) · QSA-14C | 21 of 21 targets | Synthetic providers and selected software-token configurations exercise interface and lifecycle behaviour. Physical device and key custody requirements depend on the deployed provider. |

## Source continuity

The [implementation review](ImplementationReview.md) verified all 181 production C files at [699e921](https://github.com/QRCS-CORP/QSC/commit/699e92112e61913847b187f45c3689c5851b5c40) and matched 158 files to qualification sources. All 109 changes through the reviewed checkout at 4b053af concerned assurance files or the library README. The production code and build files remained unchanged over that interval.

The [design paper comparison](../../Assurance/Common/Reports/StatusReconciliation/design-paper-reconciliation.json) found that the RCS paper matched the reviewed Git file and the CSX paper matched its archived SHA-256 digest. Both papers discuss single-call security. RCS uses 14 and 21 rounds by default, with 22 and 30 as extended profiles. The CSX paper treats 40 rounds while the implementation defaults to 20. Consult the [RCS](../Lean4/RCS.md) and [CSX](../Lean4/CSX.md) design reports for the later profile-specific and retained-state arguments.

## Evidence retention

The [historical delivery manifest](../../Assurance/legacy-primary-delivery.SHA256SUMS) originally listed 232 paths absent from the checkout. QRCS restored 207 Keccak paths and matched their hashes. The remaining 25 paths identify original AES archives.

The [retention record](../../Assurance/Common/Reports/StatusReconciliation/aes-archive-retention.json) matched the recorded sizes and digests for all 25 hosted AES archives at review time. Among the 1,253 registered members, 582 matched repository manifest hashes directly, 15 Windows text files matched after restoring their original line endings and 656 were outside the repository manifest. These categories preserve the difference between the original bytes and the text stored in Git.

The review recorded 10 March 2027 as the earliest reported expiry for the hosted archives. Durable preservation of the original ZIP files requires verified asset digests and links. The recorded retention status was pending. This decision concerns access to the historical files. The [automated AES qualification](../../Assurance/Components/AES/Results/current-qualification.json) separately records the measured results.

[Original review](../../Assurance/Common/Reports/StatusReconciliation/README.md) · [Archive inventory](../../Assurance/Components/AES/Results/artifacts.json) · [Review checksums](../../Assurance/Common/Reports/StatusReconciliation/SHA256SUMS) · [Repository manifest](../../Assurance/SHA256SUMS)

## Locating historical evidence

The [AES timing table](../../Assurance/Components/AES/Results/Executions-timing.md) links each extracted log to the corresponding archive record. The record identifies the original ZIP by artifact number and digest. The [family guide](../../Assurance/Components/Keccak/README.md#locating-the-original-construction-records) locates the four construction indexes named in the preserved Keccak summary. Historical paths inside that evidence retain their original text.
