# QSC assurance status and evidence lifecycle reconciliation

A developer selecting a build needs both the result and the decision it supports. The table below groups the 34 subjects by decision. The subsequent tables explain which operations were measured and which questions remain.

All registered campaigns are complete within their recorded scope. Dedicated campaigns for Classic McEliece and Falcon remain deferred outside the 34-subject register. See the [reader assessment](../../../../Assurance-Reports/Reviews/StatusReconciliation.md) and [current qualification decisions](../../../../Assurance-Reports/Reviews/StatusReconciliation.md).

QRCS Corporation | Engineering Assurance

## Current qualification catalogue

The published assurance catalogue integrates 34 component subjects, 1,247 stable test identifiers, 291 registered claims, 308 discipline applicability entries and 92 dependency relationships. The [current qualification status register](../../../qualification-status.json) distinguishes publication, executed qualification, analytical evidence and technical acceptance. Component reports and individual test records establish the recorded property, scope and source/configuration identity.

| Subject | Campaign | Recorded execution | Selected analytical evidence |
|---|---|---|---|
| [AES](../../../Components/AES/README.md) | QSA-03 | 26/26 jobs; 764/764 named groups; 58/58 timing targets below threshold | Eight distinct CBMC and eight distinct BINSEC production targets verified; zero current analyzer diagnostics. |
| [SHA3](../../../Components/SHA3/README.md) | QSA-01; Keccak family qualification | 492/492 hosted groups; 18 shared profiles | Four scalar timing targets, four CBMC targets and two BINSEC targets; selected compiled lifecycle inspection. |
| [SHAKE](../../../Components/SHAKE/README.md) | QSA-01; Keccak family qualification | 738/738 hosted groups; 18 shared profiles | Seven scalar timing, seven CBMC and seven BINSEC targets; selected compiled lifecycle inspection. |
| [CSHAKE](../../../Components/CSHAKE/README.md) | QSA-01; Keccak family qualification | 369/369 hosted groups; 18 shared profiles | Six scalar timing, six CBMC and six BINSEC targets; selected compiled lifecycle inspection. |
| [KMAC](../../../Components/KMAC/README.md) | QSA-01; Keccak family qualification | 820/820 hosted groups; 18 shared profiles | Eight scalar timing, eight CBMC and eight BINSEC targets; selected compiled lifecycle inspection. |
| [RCS](../../../Components/RCS/README.md) | QSA-04 | 26 compiler/backend/round profiles; 260 named groups; 200,000 fuzz executions | 38,838 successful bounded properties, four BINSEC targets, nine Z3 obligations and extended active-S-box, individual-trail and release-binary analysis. |
| [CSX](../../../Components/CSX/README.md) | QSA-05A | 42/42 jobs; 22 compiler/backend/round profiles; 220 named groups; 200,000 fuzz executions | 19,344 successful bounded properties, two BINSEC targets; integer-model, diffusion and release-binary analysis. |
| [SHA2](../../../Components/SHA2/README.md) | QSA-02 | 39/39 shared jobs; 442 shared release/sanitizer groups | Independent references, timing, bounded verification and selected relational/leaf machine-code evidence; shared campaign. |
| [HMAC](../../../Components/HMAC/README.md) | QSA-02 | 39/39 shared jobs; reference, keyed-digest and lifecycle groups | Shared SHA-2 family timing, bounded and relational evidence under registered targets. |
| [HKDF](../../../Components/HKDF/README.md) | QSA-02 | 39/39 shared jobs; extract/expand reference and parameter groups | Shared SHA-2 family timing, bounded and relational evidence under registered targets. |
| [PBMAC1](../../../Components/PBMAC1/README.md) | QSA-02 | 39/39 shared jobs; PBKDF2/PBMAC1 reference groups | Shared SHA-2 family timing, bounded and relational evidence under registered targets. |
| [Entropy](../../../Components/Entropy/README.md) | QSA-06A/B | 372 passing shared named executions; 12 unavailable and two not applicable; no registered group failures | Provider status/fault seams and selected analytical evidence; physical entropy estimates are separate. |
| [CSG](../../../Components/CSG/README.md) | QSA-06B | Shared QSA-06 generator campaign: deterministic reference and lifecycle groups | XDRBG design mapping, selected source, timing, formal and binary evidence in shared package. |
| [HCG](../../../Components/HCG/README.md) | QSA-06B | Shared QSA-06 generator campaign: HMAC-DRBG reference and lifecycle groups | Selected shared timing, formal and compiled lifecycle evidence. |
| [SecureRandom](../../../Components/SecureRandom/README.md) | QSA-06B | Shared QSA-06 cache, range and synchronized generation tests | Bounded integer mapping argument and selected context/property evidence. |
| [ChaCha](../../../Components/ChaCha/README.md) | QSA-16 | 29/29 intended jobs; 312 shared named groups | 21 timing target/profile executions, six selected formal executions; reference, lifecycle and binary evidence. |
| [Poly1305](../../../Components/Poly1305/README.md) | QSA-16 | 29/29 shared jobs; 78 standalone group executions | Shared reference, dynamic, timing and selected formal evidence. |
| [SCB](../../../Components/SCB/README.md) | QSA-05B | 30/30 jobs; 104 passing named groups | 20 timing target/profile executions; three selected formal executions and recomputed cost model. |
| [QMAC](../../../Components/QMAC/README.md) | QSA-05C | 28/28 jobs; 78 passing named groups | Six timing target/profile executions, four selected formal executions; irreducibility and linear fold model verified. |
| [Utilities](../../../Components/Utilities/README.md) | QSA-13A | 36/36 initial and supplemental targets | Selected public-length memory/integer contracts and optimized comparison/erasure inspection. |
| [SystemUtilities](../../../Components/SystemUtilities/README.md) | QSA-13B | 13/13 initial and supplemental targets | Selected collection, system and resource contracts and coverage evidence. |
| [Threading](../../../Components/Threading/README.md) | QSA-14A | 15/15 initial and supplemental targets | Selected concurrency and lifecycle evidence; event-disposal guard qualified in supplemental profiles. |
| [Networking](../../../Components/Networking/README.md) | QSA-14B | 22/22 initial and supplemental targets | Selected network representation, socket readiness and lifetime/ownership contracts. |
| [HardwareProviders](../../../Components/HardwareProviders/README.md) | QSA-14C | 21/21 initial and supplemental targets | Synthetic provider and selected SoftHSM/OpenSC independent-signature/lifecycle evidence. |
| [ML-KEM](../../../Components/ML-KEM/README.md) | QSA-07A | 32/32 jobs; 18,560 native cases | Two verified CBMC and two verified BINSEC targets; independent reference and timing evidence. |
| [ML-DSA](../../../Components/ML-DSA/README.md) | QSA-08A | 29/29 jobs; 17,040 native cases | Two verified CBMC and one verified BINSEC target; reference corpus and selected codec timing. |
| [FrodoKEM](../../../Components/FrodoKEM/README.md) | QSA-07B | 18/18 native jobs; 3,294 reference record executions | Native functional and sanitizer/reference conformance; separate analytical disciplines retained as gates. |
| [HQC](../../../Common/Reports/HQCNativeQualification/README.md) | QSA-17B | 18/18 native jobs; 432/432 indexed passing observations | Native functional and sanitizer campaign, eight stable test records and verified artifact reconciliation. |
| [SLH-DSA](../../../Components/SLH-DSA/README.md) | QSA-08B | 29/29 jobs; 2,394 native cases | Two verified CBMC and one verified BINSEC target; fixture, fuzz, static and timing evidence. |
| [ECC-P](../../../Components/ECC-P/README.md) | QSA-10A | 1,674 native groups; 324 independent reference comparisons | Shared 220 timing screens, 18 bounded SMT obligations and selected helper formal/binary evidence. |
| [ECC-Edwards](../../../Components/ECC-Edwards/README.md) | QSA-10B | 864 native groups; 144 independent reference comparisons | Shared 220 timing screens, 18 bounded SMT obligations and selected helper formal/binary evidence. |
| [Encoding](../../../Components/Encoding/README.md) | QSA-11A | 70 original + 63 regression native encoding groups | Reference, capacity contracts and selected bounded CBMC evidence. |
| [X509](../../../Components/X509/README.md) | QSA-11B | 90 original + 80 regression native X.509 groups | Selected bounded erasure/lifecycle and reference evidence; shared 10,118 successful CBMC property outcomes. |
| [TLS13](../../../Components/TLS13/README.md) | QSA-12 | 1,847/1,847 functional and interoperability case executions | Native, independent OpenSSL interoperability, sanitizer, TSan and diagnostic evidence. |

Shared campaigns are identified in the status register; the table does not add repeated family counts. The register records additional technical scope with direct links to the originating analysis and applicability records.

## Source continuity

The implementation review verified all 181 production translation-unit identities and reconciled 158 qualification source identities at the reviewed production baseline. A commit comparison from that baseline (`699e92112e61913847b187f45c3689c5851b5c40`) to the reconciliation checkout (`4b053af24fd9ca130bfd23b4caa721748767158b`) returned 109 changed files, all within Assurance or the library README. No production or build-file change occurred between those revisions. Source identity and claim-specific configuration applicability remain distinct.

[Source-review register](../ImplementationReview/source-review-register.json) · [Current status and source continuity](../../../qualification-status.json)

## Evidence retention

The original delivery manifest identified 232 paths not integrated into the initial checkout. The Keccak recovery restored 207 paths, with matching expected hashes in the current repository manifest. The remaining 25 paths are original AES ZIP archives. All 25 registered GitHub Actions artifact IDs returned matching metadata digests and sizes; the earliest reported expiry is March 10, 2027.

The retained extracted AES inventory contains 582 archive-member digest matches against the repository manifest. Fifteen Windows text files were independently retrieved, hashed and verified against their recorded original member digests after reconstructing CRLF line endings. The original archive member identities and normalized repository file identities are recorded separately. A further 656 archive members are outside the repository-present manifest and are identified in the original archive register. The original ZIP bytes remain available through the hosted archive references at the review; the durable release retention operation is tracked separately.

[Archive retention register](aes-archive-retention.json) · [Original AES archive and member register](../../../Components/AES/Results/artifacts.json) · [Repository manifest](../../../SHA256SUMS) · [Historical delivery manifest](../../../legacy-primary-delivery.SHA256SUMS)

The current AES automated qualification supplies solver evidence for seven core production target IDs and one alternate HBA target. Current GCC core and extended analyzer executions recorded zero diagnostics. Historical solver transcripts and diagnostic records retain their original execution identities; the current analytical status is recorded in the [AES qualification register](../../../Components/AES/Results/current-qualification.json).

### Original archive preservation

The [manual retention runner](retain-aes-archives.py) validates every original ZIP against the registered size and SHA-256 before publication. The dedicated manual workflow is `qsa-retain-aes-archives.yml`. It retrieves only the two revision-pinned retention files, verifies original archives, and publishes them as versioned release assets without modifying or replacing existing archive assets. The final release verification record identifies each verified asset URL and digest. Durable original ZIP retention is accepted only after successful verification of the release assets.

## Design and analytical reconciliation

The current RCS formal paper matches the exact reviewed Git blob. The current CSX formal paper matches the SHA-256 of the original archived review member. The existing papers' single-call conditional analyses and the extended reviewed cryptanalytic and implementation evidence remain traceable. The [design-paper reconciliation register](design-paper-reconciliation.json) identifies the profile, construction and transitive-semantics obligations that the published papers and supplemental research address or retain. No additional theorem or engineering acceptance decision is substituted for that evidence.

## Publication integrity

The current status register, master index, component result summaries and integrity register distinguish originating campaign states from present publication and qualification states. All original individual tests, primary evidence, claims, dependency conditions and technical acceptance decisions are retained. This reconciliation verifies existing records; it does not create new cryptographic execution results.

[Qualification status](../../../qualification-status.json) · [Master index](../../../index.json) · [Integrity review](../../../integrity-review.json) · [Release assessment](../ReleaseQualification/release-assessment.json)
