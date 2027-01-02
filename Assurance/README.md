# QSC Cryptographic Assurance and Verification Evidence

QRCS Corporation | Engineering Assurance

QSC maintains a public, source-pinned assurance programme integrating cryptographic conformance, implementation security analysis and verification of selected properties of the compiled machine code. The programme covers standardized and original cryptographic constructions, post-quantum algorithms, elliptic curve cryptography, random generation, TLS 1.3, certificate infrastructure and the foundational services on which these implementations depend.

The engineering evidence extends from independent reference vectors and cross-platform functional execution to instrumented memory and arithmetic testing, statistical leakage screening, bounded C-model verification, relational binary verification and inspection of native release instructions. Each discipline evaluates a specific property of the implementation; the component reports identify the relevant model, tested revision, backend, criteria and measured or verified outcome. Design review addresses the mathematical construction and protocol composition in parallel with implementation qualification.

## Reading the catalogue

The [reader guides](../Assurance-Reports/README.md) explain each component in application terms. This catalogue locates the measurements. For example, [TLS 1.3](../Assurance-Reports/Components/TLS13.md) used 184 native cases on ten profiles, then paired QSC with OpenSSL in both endpoint roles. The 1,840 native executions and seven interoperability exchanges all passed. The [certificate review](../Assurance-Reports/Components/X509.md) records the trust checks separately.

All 34 subjects completed their registered campaigns. The [decision table](../Assurance-Reports/Reviews/StatusReconciliation.md#what-the-qualification-decisions-mean) distinguishes acceptance for a particular scope, completion of native checks and acceptance for publication. [Broader technical release acceptance](../Assurance-Reports/Reviews/ReleaseQualification.md) remains pending.

The [Lean 4 catalogue](../Assurance-Reports/Lean4/README.md) reports 144 checked statements about mathematical models. These results have their own evidence, separate from the 1,247 implementation test identifiers. An exact result carries the conditions of its model. A conditional result also depends on the stated assumptions.

## Assurance at a glance

| Published evidence | Recorded scope |
|---|---:|
| Indexed component subjects | 34 |
| Stable test identifiers in the master index | 1,247 |
| Registered design and implementation claims | 291 |
| Recorded dependency relationships | 92 |
| Production translation-unit identities verified | 181/181 |
| Analytical test records reconciled | 233 |
| Distinct component coverage records reconciled | 23 |

The catalogue is the human-readable entrance to the assurance evidence. Stable identifiers, claims, measurements and source provenance are available in the canonical machine-readable registers:

**[Machine-readable catalogue](index.json)** · [Current qualification status](qualification-status.json) · [Qualification and evidence lifecycle](Common/Reports/StatusReconciliation/README.md) · [Claim register](claims.json) · [Discipline applicability](applicability.json) · [Dependency map](dependency-map.json) · [Integrity register](integrity-review.json) · [SHA-256 manifest](SHA256SUMS)

## Contents

- [Qualified technology catalogue](#qualified-technology-catalogue)
- [Qualification metrics](#qualification-metrics)
- [Verification disciplines and test discovery](#verification-disciplines-and-test-discovery)
- [Compiler and platform coverage](#compiler-and-platform-coverage)
- [Technical security assessments](#technical-security-assessments)
- [Evidence inheritance and interpretation](#evidence-inheritance-and-interpretation)
- [Qualification sources and revision provenance](#qualification-sources-and-revision-provenance)
- [Primary evidence and reproduction](#primary-evidence-and-reproduction)
- [Integrity and publication status](#integrity-and-publication-status)
- [Consolidated release qualification and publication](#consolidated-release-qualification-and-publication)
- [Related technical documentation](#related-technical-documentation)

## Qualified technology catalogue

Select a component to obtain its implementation description, methodology, test configurations, results, technical assessment and primary evidence. The complete campaign provenance is listed under [Qualification sources and revision provenance](#qualification-sources-and-revision-provenance). Shared test campaigns are explicitly identified so that their results are counted once.

All 34 indexed subjects have published qualification evidence for their recorded campaign scope. AES automated execution, the four Keccak construction qualifications, the FrodoKEM and HQC native campaigns, and TLS 1.3 scoped execution retain their specific acceptance dispositions. Each component's measured execution result, analytical evidence and further technical scope is identified in the [current qualification status register](qualification-status.json) and its component assessment. Classic McEliece and Falcon are implemented in QSC and assigned to separate dedicated campaigns.

### Symmetric encryption and authentication

| Component | Evaluated scope | Principal result | Evidence |
|---|---|---|---|
| [Advanced Encryption Standard (AES)](Components/AES/README.md) | AES-128/256; ECB, CBC, CTR-BE/LE, GCM, HBA-256 and PKCS#7; scalar and accelerated paths | 26/26 current jobs; 764/764 named groups | [Test index](Components/AES/Results/README.md) · [Current JSON](Components/AES/Results/current-qualification.json) · [Analysis](Components/AES/Analysis/README.md) |
| [ChaCha20 / ChaCha20-Poly1305](Components/ChaCha/README.md) | ChaCha stream and ChaCha20-Poly1305; legacy and RFC 8439 profiles; state and authenticated processing | 29/29 shared QSA-16 jobs; native and analytical results | [Test index](Components/ChaCha/Results/README.md) · [JSON](Components/ChaCha/Results/results.json) · [Analysis](Components/ChaCha/Analysis/README.md) |
| [Poly1305](Components/Poly1305/README.md) | Standalone Poly1305 and RFC 8439 authenticated-encryption integration; state and tag contracts | 29/29 shared jobs; 78/78 standalone group executions | [Test index](Components/ChaCha/Results/README.md) · [JSON](Components/ChaCha/Results/results.json) · [Analysis](Components/ChaCha/Analysis/README.md) |
| [Rijndael Cipher Stream (RCS)](Components/RCS/README.md) | RCS-256/512; 14/21 and 22/30 rounds; scalar, AES-NI, VAES and ARM | 26 evaluated profiles; 260 named groups; 200,000 fuzz executions | [Test index](Components/RCS/Results/README.md) · [JSON](Components/RCS/Results/results.json) · [Analysis](Components/RCS/Analysis/CLOSEOUT-STATUS.md) |
| [CSX authenticated stream cipher](Components/CSX/README.md) | CSX-512; 20- and 40-round configurations; scalar, AVX2, AVX-512 and ARM64 | 42/42 jobs; 220 named groups; 200,000 fuzz executions | [Test index](Components/CSX/Results/README.md) · [JSON](Components/CSX/Results/results.json) · [Analysis](Components/CSX/Analysis/SEMANTIC-REVIEW.md) |
| [QMAC polynomial authenticator](Components/QMAC/README.md) | 256-bit polynomial multiplication, full-width tags, cSHAKE256-derived subkeys and framing | 28/28 jobs; six timing and four selected formal executions | [Test index](Components/QMAC/Results/README.md) · [JSON](Components/QMAC/Results/results.json) · [Analysis](Components/QMAC/Analysis/README.md) |

### Hash functions, XOFs and key derivation

| Component | Evaluated scope | Principal result | Evidence |
|---|---|---|---|
| [SHA-2](Components/SHA2/README.md) | SHA-256, SHA-384 and SHA-512; fixed-length hash and incremental processing | 39/39 shared jobs; 442 release/sanitizer groups | [Test index](Components/SHA2/Results/README.md) · [JSON](Components/SHA2/Results/results.json) · [Analysis](Components/SHA2/Analysis/README.md) |
| [SHA-3 / Keccak-f[1600]](Components/SHA3/README.md) | SHA3-256/512 and QSC SHA3-128 extension; compact and unrolled Keccak-f[1600] | 492/492 hosted groups; 18 shared profiles | [Test index](Components/SHA3/Results/README.md) · [JSON](Components/SHA3/Results/results.json) · [Analysis](Components/SHA3/Analysis/README.md) |
| [SHAKE](Components/SHAKE/README.md) | SHAKE128/256 and QSC SHAKE512 extension; supported scalar and parallel x4/x8 paths | 738/738 hosted groups; 18 shared profiles | [Test index](Components/SHAKE/Results/README.md) · [JSON](Components/SHAKE/Results/results.json) · [Analysis](Components/SHAKE/Analysis/README.md) |
| [cSHAKE](Components/CSHAKE/README.md) | cSHAKE128/256 and QSC cSHAKE512 extension; function-name and customization framing | 369/369 hosted groups; 18 shared profiles | [Test index](Components/CSHAKE/Results/README.md) · [JSON](Components/CSHAKE/Results/results.json) · [Analysis](Components/CSHAKE/Analysis/README.md) |
| [KMAC / KMACXOF](Components/KMAC/README.md) | KMAC/KMACXOF128/256 and QSC 512 extensions; applicable parallel fixed-output paths | 820/820 hosted groups; 18 shared profiles | [Test index](Components/KMAC/Results/README.md) · [JSON](Components/KMAC/Results/results.json) · [Analysis](Components/KMAC/Analysis/README.md) |
| [HMAC](Components/HMAC/README.md) | HMAC-SHA-256/384/512; keyed digest, incremental and lifecycle contracts | 39/39 shared QSA-02 jobs; reference and lifecycle tests | [Test index](Components/SHA2/Results/README.md) · [JSON](Components/SHA2/Results/results.json) · [Analysis](Components/SHA2/Analysis/README.md) |
| [HKDF](Components/HKDF/README.md) | HKDF-SHA-256/384/512; extract, expand and parameter contracts | 39/39 shared QSA-02 jobs; extract/expand reference tests | [Test index](Components/SHA2/Results/README.md) · [JSON](Components/SHA2/Results/results.json) · [Analysis](Components/SHA2/Analysis/README.md) |
| [PBMAC1 / PBKDF2](Components/PBMAC1/README.md) | PBKDF2-HMAC and PBMAC1 SHA-256/384/512; password-based derivation and authentication | 39/39 shared QSA-02 jobs; PBKDF2/PBMAC1 reference tests | [Test index](Components/SHA2/Results/README.md) · [JSON](Components/SHA2/Results/results.json) · [Analysis](Components/SHA2/Analysis/README.md) |
| [SCB cost-based KDF](Components/SCB/README.md) | SCB-256/512 cost-based derivation and stateful generation; allocation and cost model | 30/30 jobs; 20 timing and three selected formal executions | [Test index](Components/SCB/Results/README.md) · [JSON](Components/SCB/Results/results.json) · [Analysis](Components/SCB/Analysis/README.md) |

### Randomness and entropy

| Component | Evaluated scope | Principal result | Evidence |
|---|---|---|---|
| [Entropy and platform providers](Components/Entropy/README.md) | ACP, CJP, RDP, CSP and ETR; provider availability, status and acquisition contracts | Shared campaign: 372 named passing executions; provider contract tests | [Test index](Components/Entropy/Results/README.md) · [JSON](Components/Entropy/Results/results.json) · [Analysis](Components/Entropy/Extended-Analysis/README.md) |
| [Cryptographic Sponge Generator (CSG)](Components/CSG/README.md) | Cryptographic Sponge Generator; SHAKE256 and XDRBG-256 candidate interfaces | Shared campaign: reference and deterministic generation tests | [Test index](Components/Entropy/Results/README.md) · [JSON](Components/Entropy/Results/results.json) · [Analysis](Components/Entropy/Extended-Analysis/README.md) |
| [HMAC Cryptographic Generator (HCG)](Components/HCG/README.md) | HMAC Cryptographic Generator; HMAC-DRBG SHA-512 | Shared campaign: HMAC-DRBG reference and lifecycle tests | [Test index](Components/Entropy/Results/README.md) · [JSON](Components/Entropy/Results/results.json) · [Analysis](Components/Entropy/Extended-Analysis/README.md) |
| [SecureRandom](Components/SecureRandom/README.md) | Cache, range, synchronized generation and lifecycle contracts | Shared campaign: cache, range and synchronized generation tests | [Test index](Components/Entropy/Results/README.md) · [JSON](Components/Entropy/Results/results.json) · [Analysis](Components/Entropy/Extended-Analysis/README.md) |

### Post-quantum key encapsulation and signatures

| Component | Evaluated scope | Principal result | Evidence |
|---|---|---|---|
| [ML-KEM (Kyber)](Components/ML-KEM/README.md) | ML-KEM-512/768/1024; separate Kyber-1280 extension; qualified and selected APIs | 32/32 jobs; 18,560 native case executions | [Test index](Components/ML-KEM/Results/README.md) · [JSON](Components/ML-KEM/Results/results.json) · [Analysis](Components/ML-KEM/Analysis/README.md) |
| [FrodoKEM](Components/FrodoKEM/README.md) | FrodoKEM-640/976/1344-SHAKE; generic and qualified interfaces | 18/18 native jobs; 3,294 reference record executions | [Test index](Components/FrodoKEM/Results/README.md) · [JSON](Components/FrodoKEM/Results/results.json) · [Analysis](Components/FrodoKEM/Analysis/README.md) |
| [ML-DSA (Dilithium)](Components/ML-DSA/README.md) | ML-DSA-44/65/87 pure-message interfaces; deterministic and hedged signing | 29/29 jobs; 17,040 native case executions | [Test index](Components/ML-DSA/Results/README.md) · [JSON](Components/ML-DSA/Results/results.json) · [Analysis](Components/ML-DSA/Analysis/README.md) |
| [SLH-DSA (SPHINCS+)](Components/SLH-DSA/README.md) | Six SHAKE FIPS 205 parameter sets; SHAKE-512s extension and four compatibility profiles | 29/29 jobs; 2,394 native case executions | [Test index](Components/SLH-DSA/Results/README.md) · [JSON](Components/SLH-DSA/Results/results.json) · [Analysis](Components/SLH-DSA/Analysis/README.md) |
| [Hamming Quasi-Cyclic (HQC)](Common/Reports/HQCNativeQualification/README.md) | Implemented Hamming Quasi-Cyclic KEM; native and instrumented interfaces | 18/18 native jobs; 432/432 indexed passing observations | [Test index](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/README.md) · [JSON](Common/Reports/HQCNativeQualification/results.json) · [Integrity](Common/Reports/HQCNativeQualification/SHA256SUMS) |

### Elliptic curve cryptography

| Component | Evaluated scope | Principal result | Evidence |
|---|---|---|---|
| [Prime-field ECDH / ECDSA](Components/ECC-P/README.md) | ECDH and ECDSA; P-256, P-384, P-521; generic and explicit interfaces | 1,674 named group executions; 324 independent comparisons | [Test index](Components/ECC-P/Results/README.md) · [JSON](Components/ECC-P/Results/results.json) · [Analysis](Components/ECC-P/Analysis/README.md) |
| [Edwards and Montgomery curves](Components/ECC-Edwards/README.md) | X25519, X448, Ed25519 and Ed448; generic and explicit interfaces | 864 named group executions; 144 independent comparisons | [Test index](Components/ECC-P/Results/README.md) · [JSON](Components/ECC-P/Results/results.json) · [Analysis](Components/ECC-P/Analysis/README.md) |

### Protocol and certificate infrastructure

| Component | Evaluated scope | Principal result | Evidence |
|---|---|---|---|
| [Transport Layer Security 1.3](Components/TLS13/README.md) | TLS 1.3 handshake, record layer, key schedule, certificates, resumption, hybrid/native and independent peer profiles | 1,847/1,847 native and independent interoperability cases | [Test index](Components/TLS13/Results/README.md) · [JSON](Components/TLS13/Results/results.json) · [Analysis](Components/TLS13/Analysis/README.md) |
| [Encoding / ASN.1 / OIDs](Components/Encoding/README.md) | Base64, hexadecimal, BER/DER, PEM, OID, capacity and reference contracts | 70 original + 63 retained regression native groups; reference and bounded contract evidence | [Test index](Components/Encoding/Results/README.md) · [JSON](Components/Encoding/Results/results.json) · [Analysis](Components/X509/Analysis/README.md) |
| [X.509 certificate infrastructure](Components/X509/README.md) | Certificates, CSR, CRL, validation policy, PKCS#8/#12, classical/PQ signatures and key lifecycle | 90 original + 80 retained regression native groups; lifecycle and bounded erasure evidence | [Test index](Components/X509/Results/README.md) · [JSON](Components/X509/Results/results.json) · [Analysis](Components/X509/Analysis/README.md) |

### Foundational infrastructure

| Component | Evaluated scope | Principal result | Evidence |
|---|---|---|---|
| [Memory / integer / configuration utilities](Components/Utilities/README.md) | Memory and integer utilities, donna128, transpose and processor detection | 36/36 initial and supplemental targets passed | [Test index](Components/Utilities/Results/README.md) · [JSON](Components/Utilities/Results/results.json) · [Analysis](Components/Utilities/Analysis/README.md) |
| [System utilities and data structures](Components/SystemUtilities/README.md) | Arrays, collections, lists, queues, sorting, strings, files, folders, console, system and time services | 13/13 initial and supplemental targets passed | [Test index](Components/SystemUtilities/Results/README.md) · [JSON](Components/SystemUtilities/Results/results.json) · [Analysis](Components/SystemUtilities/Analysis/README.md) |
| [Threading and synchronization](Components/Threading/README.md) | Async execution, events, thread pools, mutexes and task lifecycle | 15/15 initial and supplemental targets passed | [Test index](Components/Threading/Results/README.md) · [JSON](Components/Threading/Results/results.json) · [Analysis](Components/Threading/Analysis/README.md) · [Event regression](Components/Threading/Analysis/README.md) |
| [Networking and sockets](Components/Networking/README.md) | IPv4/IPv6 representations, local transport, readiness, ownership and IOCP | 22/22 initial and supplemental targets passed | [Test index](Components/Networking/Results/README.md) · [JSON](Components/Networking/Results/results.json) · [Analysis](Components/Networking/Analysis/README.md) |
| [Hardware providers and PKCS#11](Components/HardwareProviders/README.md) | Synthetic provider contracts, SoftHSM/PKCS#11 and selected TLS signer adapters | 21/21 initial and supplemental targets passed | [Test index](Components/HardwareProviders/Results/README.md) · [JSON](Components/HardwareProviders/Results/results.json) · [Analysis](Components/HardwareProviders/Analysis/README.md) |

[Consolidated Keccak family report](Components/Keccak/README.md) describes the common permutation and all four construction-specific campaigns.

## Qualification metrics

The following family summaries provide a consistent view of the scale, methods and principal results of the campaigns. Counts retain their original units; individual vector or case executions, named test groups, CI jobs, timing measurements and successful formal property checks describe different aspects of the work. Shared campaigns are reported together and repeated configurations are not additional unique test definitions.

### Symmetric encryption and authentication qualification

| Campaign | Execution scope and functional results | Selected analytical and robustness results | Detailed evidence |
|---|---|---|---|
| AES (QSA-03) | 26/26 current jobs across 11 compiler/backend profiles; 764/764 release and sanitizer groups | 58/58 production timing assessments below threshold, maximum absolute t = 3.621476; 18/18 qualified controls; eight verified CBMC and eight BINSEC target IDs; zero current GCC analyzer diagnostics | [Results](Components/AES/Results/README.md) · [Analysis](Components/AES/Analysis/README.md) · [Coverage](Components/AES/Results/coverage.json) |
| ChaCha / Poly1305 (QSA-16) | 29/29 intended jobs; 312 named functional group executions across stream, authenticator and AEAD interfaces | 21 timing target/profile executions; six selected formal target executions; three verified BINSEC targets; fuzz and release binary evidence | [Results](Components/ChaCha/Results/README.md) · [Analysis](Components/ChaCha/Analysis/README.md) |
| RCS (QSA-04) | 26 compiler/backend/round profiles, 52 release/instrumented executions; 1,040 frozen known-answer cases, 2,912 independent reference records, 260 named groups | 200,000 fuzz executions; 2,048 independent-context concurrent transactions; 7,998,240 timing observations (maximum absolute t = 4.297904); six CBMC targets, 38,838 successful property checks, four BINSEC targets, nine Z3 obligations; 984/984 measured scalar lines per round profile | [Results](Components/RCS/Results/results.json) · [Coverage](Components/RCS/Results/coverage.json) · [Extended analysis](Components/RCS/Extended-Analysis/README.md) |
| CSX (QSA-05A) | 42/42 intended jobs; 22 compiler/backend/round profiles and 44 release/instrumented executions; 88 chained known-answer records, 1,232 independent reference records and 220 named groups | 200,000 fuzz executions; 1,024 concurrent transactions; 7,998,240 timing observations (maximum absolute t = 2.796936); four CBMC targets, 19,344 successful property checks, two BINSEC targets; 265/266 scalar lines per round profile | [Results](Components/CSX/Results/results.json) · [Coverage](Components/CSX/Results/coverage.json) · [Extended analysis](Components/CSX/Extended-Analysis/README.md) |
| QMAC (QSA-05C) | 28/28 intended jobs; independent reference, arithmetic, state and framing tests; 119 indexed evidence records | Six timing target/profile executions, maximum recorded absolute t = 3.282127; four selected formal executions, 28 primary archives | [Results](Components/QMAC/Results/README.md) · [Analysis](Components/QMAC/Analysis/README.md) |

### AES current qualification (QSA-03)

The current AES campaign evaluates the core modes and both HBA configurations, with independently recorded functional reference, timing and formal results. The historical campaign additionally recorded 212,316 functional case/record executions and 9,369 extended coverage reference-record executions. These historical measurements retain their original source identities and are separate from the current 764 passing group executions. [Current AES execution evidence](Components/AES/Results/README.md#current-qualification-executions).

### RCS qualification (QSA-04)

The RCS analytical campaign includes four reference round-algebra checks and nine bounded Z3 obligations, measured coverage of 984/984 scalar lines per round profile and 145/182 original scalar branches taken. Six performance backend profiles and eight supplemental negative-path executions are recorded. All 60 original and supplemental archives are retained under [RCS primary evidence](Components/RCS/Results/Archives/).

### CSX qualification (QSA-05A)

CSX's design evidence includes 512 inverse-core trials, 32,768 empirical diffusion observations and three exact integer-model obligations. Compiled-code analysis reconciles all 22 original release binary identities, with 79,816 instruction-byte rows (334,990 bytes) verified and eight comparison and five erasure variants reviewed. Five backend performance profiles completed; the [43 retained primary archives](Components/CSX/Results/Archives/) provide the evidence for the recorded results.

### Hash, XOF and derivation qualification

| Campaign | Execution scope and functional results | Selected analytical and robustness results | Detailed evidence |
|---|---|---|---|
| Keccak family (QSA-01) | 18/18 hosted profiles; 2,419/2,419 named group executions; 34,558 historical scalar deterministic cases | 25 timing targets; 25 CBMC targets with 123,990 successful property checks; 23 BINSEC targets; six compiled GCC inventories with 100% function reach and about 99.8% line coverage | [Family report](Components/Keccak/README.md) · [Platform evidence](Components/Keccak/Results/Supplemental/PlatformQualification.md) |
| SHA-2, HMAC, HKDF, PBMAC1 (QSA-02) | 39/39 jobs across 17 implementation profiles; 34 release/sanitizer builds, 442 release/sanitizer named groups and 104 coverage groups | Eight GCC analyzer profiles with zero warnings; 16 timing target executions and 16,796,304 target observations (maximum absolute t = 3.452866); five CBMC targets, 33,636 successful property checks, three BINSEC targets; 100,000 fuzz executions | [Shared results](Components/SHA2/Results/README.md) · [Analysis](Components/SHA2/Analysis/README.md) |
| SCB (QSA-05B) | 30/30 intended jobs; independent reference, lifecycle and resource-cost evaluation; 184 indexed evidence records | 20 timing target/profile executions, maximum recorded absolute t = 3.943008; three selected formal executions; design and cost model | [Results](Components/SCB/Results/README.md) · [Analysis](Components/SCB/Analysis/README.md) · [Design](Components/SCB/Design/README.md) |

### Keccak family current qualification

Four construction-specific result sets provide a precise breakdown of the shared 18-profile qualification.

| Component | Original scalar deterministic cases | Hosted named groups passed | Scalar timing / CBMC / BINSEC targets |
|---|---:|---:|---:|
| [SHA-3](Components/SHA3/README.md) | 534 | 492/492 | 4 / 4 / 2 |
| [SHAKE](Components/SHAKE/README.md) | 4,704 | 738/738 | 7 / 7 / 7 |
| [cSHAKE](Components/CSHAKE/README.md) | 18,228 | 369/369 | 6 / 6 / 6 |
| [KMAC/KMACXOF](Components/KMAC/README.md) | 11,092 | 820/820 | 8 / 8 / 8 |
| **Total** | **34,558** | **2,419/2,419** | **25 / 25 / 23** |

The hosted matrix comprises 1,062 release, 1,062 sanitizer and 295 coverage groups across 41 profile/mode combinations, with zero reported sanitizer diagnostics. The separate local supplemental campaign completed 472/472 named groups. The scalar timing targets remained below their decision threshold; formal target properties and model settings are documented by construction. [Family analysis and reproduction](Components/Keccak/README.md) · [Hosted platform results](Components/Keccak/Results/Supplemental/PlatformQualification.md) · [Core acceptance register](Components/Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json).

### SHA-2 family qualification (QSA-02)

The SHA-2 family records 17 release binary identities, 268,961 instruction-byte rows (1,092,326 bytes) and 1,512 comparison/erasure leaf rows. Eight performance profiles produced 96 measurement sets. The 39 retained archives and 922 verified internal manifest entries support the four individually selectable subjects. [Shared analytical review](Components/SHA2/Analysis/README.md) · [Primary artifact register](Components/SHA2/Results/artifacts.json).

### Randomness qualification (QSA-06A / QSA-06B)

| Campaign | Execution scope and functional results | Selected analytical and robustness results | Detailed evidence |
|---|---|---|---|
| Entropy, CSG, HCG and SecureRandom | 372 named passing executions; 2,160 independent reference output comparisons; 20,480 deterministic property cases | 50,000 instrumented fuzz executions; four CBMC targets, four scalar BINSEC targets and four scalar Dudect target/profile measurements; 36 retained archives and 891 verified internal manifest entries | [Results](Components/Entropy/Results/README.md) · [Extended analysis](Components/Entropy/Extended-Analysis/README.md) · [Archive register](Components/Entropy/Results/retained-archives.json) |

Provider availability and physical external-entropy-device qualification are identified separately from software generation and reference results in the [randomness component evidence](Components/Entropy/README.md).

### Post-quantum KEM and signature qualification

| Campaign | Execution scope and functional results | Selected analytical and robustness results | Detailed evidence |
|---|---|---|---|
| ML-KEM (QSA-07A) | 32/32 jobs; 20 native profiles; 740 native groups and 18,560 cases; 48 separate Kyber-1280 reference case executions | 296 sanitizer groups; 100,000 fuzz invocations; six timing target observations (6,298,614 samples); two BINSEC verified targets | [Results](Components/ML-KEM/Results/README.md) · [Analysis](Components/ML-KEM/Analysis/README.md) |
| FrodoKEM (QSA-07B) | 18/18 native jobs; 108 functional groups and 3,294 reference-derived record executions across three SHAKE parameter sets | Eight sanitizer profiles, 48 sanitizer groups and 264 sanitizer record executions; 442 archive members hashed | [Results](Components/FrodoKEM/Results/README.md) · [Analysis](Components/FrodoKEM/Analysis/README.md) |
| ML-DSA (QSA-08A) | 29/29 jobs; 960 native groups and 17,040 native cases; independent correspondence for 210 distinct applicable fixtures | 20,000 fuzz invocations; selected scalar timing, bounded source and relational binary codec properties; native release disassembly retained | [Results](Components/ML-DSA/Results/README.md) · [Analysis](Components/ML-DSA/Analysis/README.md) |
| SLH-DSA (QSA-08B) | 29/29 jobs; 694 native groups and 2,394 cases; 103 distinct public fixtures and 2,060 fixture executions | 250 sanitizer groups; 4,000 instrumented verification mutations; eight timing observations, two verified CBMC targets and one verified BINSEC target | [Results](Components/SLH-DSA/Results/README.md) · [Analysis](Components/SLH-DSA/Analysis/README.md) |
| HQC (QSA-17B native) | 18/18 jobs, 54 builds; 432 native group executions and 5,400 generic KEM round-trip observations | Eight sanitizer profiles; all 18 original archive digests, 462 member hashes and 444 embedded manifest entries independently verified | [Native qualification](Common/Reports/HQCNativeQualification/README.md) · [Results](Common/Reports/HQCNativeQualification/results.json) |

#### FrodoKEM native conformance (QSA-07B)

The native campaign evaluates all three FrodoKEM-SHAKE parameter sets with independent reference-derived cases, deterministic operations and encapsulation/decapsulation lifecycle checks. See the [FrodoKEM component report](Components/FrodoKEM/README.md).

#### SLH-DSA qualification (QSA-08B)

The signature campaign evaluates all six SHAKE parameter sets with fixed public fixtures, signature generation and verification, tampered-input rejection, instrumented mutations and selected analytical properties. See the [SLH-DSA component report](Components/SLH-DSA/README.md).

Standardized parameter sets, extensions and configured compatibility interfaces are separately defined in the component reports. The HQC native campaign is indexed in the master catalogue; its separately retained test and archive records are linked at their immutable publication revision.

### Elliptic curve qualification (QSA-10A / QSA-10B)

| Campaign | Execution scope and functional results | Selected analytical and robustness results | Detailed evidence |
|---|---|---|---|
| Prime-field, Edwards and Montgomery curves | 18/18 shared native jobs; 2,538 named group executions and 468 independent reference comparisons across the two subjects | 220/220 timing screens below threshold; 18 bounded SMT counterexample queries resolved UNSAT; four CBMC helper/control proofs; 39/39 workflow jobs across the extended campaign | [Results](Components/ECC-P/Results/README.md) · [Analysis](Components/ECC-P/Analysis/README.md) · [Archives](Components/ECC-P/Results/artifacts.json) |

The prime-field implementation accounts for 1,674 groups and 324 independent comparisons; Edwards and Montgomery account for 864 groups and 144 independent comparisons. The analytical register separately records the four verified helper/control properties and the whole-operation analysis attempts (25 CBMC and 60 BINSEC runs) that did not establish complete proofs under their computational bounds. It records 43 verified archive digests and 3,070 internal manifest entries.

### Encoding, ASN.1 and X.509 qualification (QSA-11A / QSA-11B)

| Campaign | Execution scope and functional results | Selected analytical and robustness results | Detailed evidence |
|---|---|---|---|
| Encoding and certificate infrastructure | 9/9 original profiles, 160 groups (70 Encoding, 90 X.509); eight retained regression profiles, 143 groups; 384 fixed codec fixture executions; five lifecycle profiles, 25 groups | 2/2 production-bound CBMC targets, 10,118 successful property checks; 2/2 qualified controls; 18,513 abstract capacity cases and 4,374 lifecycle transitions; joint measured line coverage 7,617/14,960 (28 files) | [Encoding results](Components/Encoding/Results/README.md) · [X.509 results](Components/X509/Results/README.md) · [Analysis](Components/X509/Analysis/README.md) · [Coverage](Components/X509/Results/coverage.json) |

The shared qualification evaluates public codec fixtures, parsing behavior, certificate policy, key ownership and storage lifecycle. Selected GCC x86-64 erasure inspection provides binary-level evidence. All 29 original hosted archive digests and 37 embedded manifest entries were verified.

### TLS 1.3 qualification (QSA-12)

| Campaign | Execution scope and functional results | Selected analytical and robustness results | Detailed evidence |
|---|---|---|---|
| TLS 1.3 | 184 native cases across 37 stages; ten executed native profiles and 1,840/1,840 passing case executions; 7/7 OpenSSL interoperability executions across six distinct role/profile combinations | **1,847/1,847 total passing case executions**; ASan/UBSan/LSan and ThreadSanitizer results without reported diagnostics; zero TLS-specific compiler diagnostics; 7,373/9,624 measured executable lines | [Results](Components/TLS13/Results/README.md) · [Analysis](Components/TLS13/Analysis/README.md) · [Coverage](Components/TLS13/Results/coverage.json) |

Native tests exercise the handshake, certificate authentication, key schedule and updates, record processing, resumption and classical, post-quantum and hybrid key establishment. Independent OpenSSL 3.5.5 peer tests verified authenticated client and server exchanges with AES-128-GCM/P-256, AES-256-GCM/P-384 and ChaCha20-Poly1305/X25519.

### Foundation and system services

| Campaign | Execution scope and functional results | Selected analytical and robustness results | Detailed evidence |
|---|---|---|---|
| Memory, integer and configuration utilities | 10/10 initial + 26/26 supplemental targets; 270 indexed observations | Selected bounded and relational properties, timing, sanitizer, coverage and object-code inspection | [Results](Components/Utilities/Results/README.md) · [Analysis](Components/Utilities/Analysis/README.md) |
| System utilities | 7/7 initial + 6/6 supplemental targets; 100 indexed observations | Collection, file and folder lifecycle, platform contracts, instrumented tests | [Results](Components/SystemUtilities/Results/README.md) · [Analysis](Components/SystemUtilities/Analysis/README.md) |
| Threading and synchronization | 8/8 initial + 7/7 supplemental targets; 133 indexed observations | Event lifecycle regression, sanitizer and TSan evidence; qualified event revision recorded | [Results](Components/Threading/Results/README.md) · [Analysis](Components/Threading/Analysis/README.md) |
| Networking | 8/8 initial + 14/14 supplemental targets; 141 indexed observations | Local transport, readiness and idle IOCP lifecycle, instrumentation and coverage | [Results](Components/Networking/Results/README.md) · [Analysis](Components/Networking/Analysis/README.md) |
| Hardware providers | 7/7 initial + 14/14 supplemental targets; 1,402 indexed observations | Synthetic provider contracts, independent SoftHSM/OpenSC interoperability and selected TLS signer adapters | [Results](Components/HardwareProviders/Results/README.md) · [Analysis](Components/HardwareProviders/Analysis/README.md) |
| **Total** | **107/107 target configurations (40 initial + 67 supplemental)** | **2,046 indexed observations** | [Implementation review](Common/Reports/ImplementationReview/README.md) |

These results qualify the recorded software, platform and synthetic-provider contracts. Physical-device acceptance is specific to the selected hardware and its provider configuration.

## Verification disciplines and test discovery

QSC's verification methods complement one another. A known-answer test checks output correctness; instrumentation checks dynamic execution for memory and arithmetic faults; a bounded proof verifies assertions under specified model assumptions; a relational binary analysis evaluates the generated instructions under an explicit public/secret input model. Combining the evidence provides an implementation-level assessment that is more informative than functional regression alone.

| Discipline | Method and acceptance criterion | Representative direct evidence |
|---|---|---|
| Functional and reference correspondence | Published vectors, independent implementations and deterministic reference comparisons; expected outputs, round trips and state transitions must agree. | [AES functional evidence](Components/AES/README.md#functional-and-instrumented-qualification) · [ML-KEM independent reference](Components/ML-KEM/Results/Tests/QSA-MLKEM-1280-REF-001.json) · [FrodoKEM test index](Components/FrodoKEM/Results/README.md) |
| Negative and boundary testing | Evaluate rejection, lengths, capacity, lifecycle and API behavior against the corresponding contract. | [ECC tests](Components/ECC-P/Results/README.md) · [Encoding fixtures](Components/Encoding/Results/README.md) · [TLS tests](Components/TLS13/Results/README.md) |
| Interoperability | Confirm independently implemented reference correspondence or authenticated application exchange between independent peers. | [TLS OpenSSL interoperability](Components/TLS13/Results/README.md) · [X.509 tests](Components/X509/Results/README.md) · [Provider interoperability](Components/HardwareProviders/Results/README.md) |
| Dynamic instrumentation | ASan, UBSan, LSan and TSan where specified; run the recorded suite and examine errors and diagnostics rather than equating compilation with execution. | [Keccak platform evidence](Components/Keccak/Results/Supplemental/PlatformQualification.md) · [TLS qualification](Components/TLS13/README.md) · [Threading tests](Components/Threading/Results/README.md) |
| Static analysis | Compiler diagnostic and GCC analyzer examination, with finding-specific disposition. | [AES](Components/AES/README.md#static-analysis) · [SHA-2](Components/SHA2/Analysis/README.md) · [RCS static target](Components/RCS/Results/Tests/QSA-RCS-STATIC-001.json) |
| Source coverage | Instrument executable lines, functions and branches with exact per-build denominators; preserve backend-specific inventories. | [AES coverage](Components/AES/Results/coverage.json) · [Keccak](Components/Keccak/README.md#coverage) · [Consolidated coverage](Common/Reports/CoverageReconciliation/README.md) |
| Fuzz testing | Bounded, instrumented generated-input campaigns exercise selected state and input contracts; record iteration counts and findings. | [AES fuzz qualification](Components/AES/README.md#coverage-guided-fuzzing) · [RCS fuzz target](Components/RCS/Results/Tests/QSA-RCS-FUZZ-001.json) · [CSX fuzz target](Components/CSX/Results/Tests/QSA-CSX-FUZZ-001.json) · [ML-KEM fuzz target](Components/ML-KEM/Results/Tests/QSA-MLKEM-FUZZ-001.json) |
| Statistical side-channel timing | Dudect and Welch t-statistic screening across specified input classes, sample counts and thresholds, with synthetic controls to establish measurement discrimination. | [AES timing](Components/AES/README.md#timing) · [Keccak analysis](Components/Keccak/README.md#statistical-and-formal-analysis) · [SHA-2 analysis](Components/SHA2/Analysis/README.md) · [ECC analysis](Components/ECC-P/Analysis/README.md) |
| Bounded C-model verification | CBMC checks specified memory, arithmetic, lifecycle and behavioral assertions over bounded inputs and loop unwinding. Separate verified target properties from tool controls. | [AES CBMC](Components/AES/README.md#cbmc) · [RCS CBMC](Components/RCS/Results/Tests/QSA-RCS-CBMC-002.json) · [ML-KEM CBMC](Components/ML-KEM/Results/README.md) · [X.509 analysis](Components/X509/Analysis/README.md) |
| Relational binary verification | BINSEC evaluates selected compiled functions under explicit symbolic input and execution assumptions; verification is attached to the precise binary and property. | [AES BINSEC](Components/AES/README.md#binsec) · [CSX BINSEC](Components/CSX/Results/Tests/QSA-CSX-BINSEC-002.json) · [ML-DSA analysis](Components/ML-DSA/Analysis/README.md) |
| Native machine-code inspection | Reconcile release image and object identities, instruction bytes, compiled backend selection and selected comparison and erasure operations. | [AES compiled-code inspection](Components/AES/README.md#compiled-code-inspection) · [RCS extended review](Components/RCS/Extended-Analysis/README.md) · [CSX extended review](Components/CSX/Extended-Analysis/README.md) · [Keccak platform report](Components/Keccak/Results/Supplemental/PlatformQualification.md) |
| Concurrency and lifecycle | Independent-context transactions, thread instrumentation, ownership and synchronization tests; evaluate expected state and cleanup outcomes. | [RCS thread target](Components/RCS/Results/Tests/QSA-RCS-THREAD-001.json) · [CSX thread target](Components/CSX/Results/Tests/QSA-CSX-THREAD-001.json) · [Threading analysis](Components/Threading/Analysis/README.md) |
| Cryptographic design | Specification correspondence, construction-security arguments, mathematical models, algebraic and SMT properties, and documented operational assumptions. | [RCS design](Components/RCS/Design/RECONCILIATION.md) · [CSX design](Components/CSX/Design/RECONCILIATION.md) · [SCB design](Components/SCB/Design/README.md) · [QMAC design](Components/QMAC/Design/README.md) |
| Performance | Measure implementation throughput and operation costs under registered hardware/compiler profiles; retain configuration-specific results. | [RCS performance](Components/RCS/README.md#performance) · [CSX measurements](Components/CSX/Results/performance.json) · [SHA-2 results](Components/SHA2/Results/README.md) |

### Evidence discovery by test identifier or property

- The [component catalogue](#qualified-technology-catalogue) links every indexed subject to its human-readable test index, structured results and analytical assessment.
- The [master index](index.json) maps all 1,247 stable test identifiers to individual result records, including immutable links to the eight separately retained HQC records.
- The [claim register](claims.json) connects security properties to their supporting test identifiers and review dispositions.
- The [applicability register](applicability.json) identifies disciplines selected for each subject and the associated evidence status.
- The [analytical evidence register](Common/Reports/AnalyticalReview/analytical-evidence-register.json) consolidates the registered timing, bounded and compiled-code observations.

## Compiler and platform coverage

Each component records the compiler version, build flags, operating system, processor architecture, algorithm parameters and execution mode. The following matrix summarizes the principal environment coverage across the published families; the linked component reports define the executed combinations.

| Campaign family | Native platform and compiler coverage | Implementation and analytical profile selection |
|---|---|---|
| AES | GCC/Clang Linux x86-64 and ARM; MSVC Windows x64 | Scalar, AES-NI, VAES and ARM AES; native/ASan/UBSan or MSVC ASan as registered; selected scalar timing and formal targets |
| Keccak | GCC/Clang Linux x86-64 and ARM64; MSVC Windows | 18 hosted profiles: baseline, unrolled, AVX2/AVX512, NEON, portable ARM64 and SHA3 extensions; actual MSBuild AVX/AVX2/AVX512 library builds; scalar formal campaign |
| SHA-2, HMAC, HKDF, PBMAC1 | GCC/Clang Linux, MSVC Windows, as recorded | 17 native implementation profiles; release/sanitizer, static, coverage, timing and selected scalar verification |
| ChaCha/Poly1305, RCS, CSX, QMAC and SCB | GCC/Clang Linux x86-64/ARM64 and MSVC Windows configurations, as recorded by component | Supported portable and accelerated backends; round/cost/mode variants; selected timing, C-model and binary analysis |
| Entropy and random generation | Recorded Linux, Windows and Darwin provider profiles | Native availability, deterministic references, lifecycle and selected scalar analytical targets |
| ML-KEM, ML-DSA, FrodoKEM, SLH-DSA | GCC/Clang Linux, MSVC Windows and Apple Clang ARM64 profiles where recorded | Scalar and selected SIMD configurations, parameter sets, release and sanitizer profiles; component-specific analytical targets |
| ECC | Linux, Windows and Apple Clang ARM64 profiles in the registered native matrix | Portable and accelerated configurations, independent reference, scalar timing, bounded models and compiled-code analysis |
| Encoding and X.509 | Linux GCC/Clang P1/P3/P5 where registered, MSVC Windows x64, Apple Clang ARM64 | Native regression, cleanup and lifecycle profiles, Linux ASan/UBSan, gcov and selected scalar erasure contracts |
| TLS 1.3 | GCC/Clang Linux, MSVC Windows and Apple Clang ARM64; OpenSSL on Linux loopback | Baseline and AVX2 native execution, ASan/UBSan/LSan, TSan, coverage; independent peer profiles |
| Foundational services and HQC | Component-specific native Linux/Windows/macOS profiles and software-provider configurations | Portable, accelerated and instrumented targets as recorded; selected utility models and native HQC reference scope |

The [Keccak platform report](Components/Keccak/Results/Supplemental/PlatformQualification.md) documents compiler flags, actual architecture-specific object instructions, Visual Studio linkage and 14 passing Linux integration smoke builds. The [CSX release inventory](Components/CSX/Analysis/release-inventory.json) preserves the original binary identities. Functional execution, instrumented execution, binary extraction and formal verification retain separate profile identities; each formal result is tied to its model and evaluated binary.

## Technical security assessments

The assurance programme assesses both design and implementation. Cryptographic reference tests establish correspondence with the specified behavior; timing and binary analysis evaluate implementation properties that source-level functional tests alone cannot measure. Security arguments identify the assumptions and composition conditions appropriate to each construction.

- [RCS final technical security assessment](Components/RCS/README.md#final-technical-security-assessment) evaluates the authenticated Rijndael construction, with [extended analysis](Components/RCS/Extended-Analysis/README.md) covering conservative individual-trail bounds for all four profiles, conditional fixed-framing construction security and native instruction-byte reconciliation across the 26 release profiles.
- [CSX final technical security assessment](Components/CSX/README.md#final-technical-security-assessment) evaluates the authenticated ARX construction, with [extended analysis](Components/CSX/Extended-Analysis/README.md) covering reversible-core properties, quantitative diffusion, integer models, conditional keyed feed-forward and online authentication arguments, and compiled comparison and erasure operations.
- [QMAC](Components/QMAC/Design/README.md) and [SCB](Components/SCB/Design/README.md) document their mathematical construction and cost or arithmetic models with corresponding implementation evidence.
- [Protocol and design review](Common/Reports/DesignProtocolReview/README.md) reconciles the registered design, protocol and dependency evidence, including TLS 1.3 and X.509.

### Production code coverage reconciliation

The [coverage reconciliation report](Common/Reports/CoverageReconciliation/README.md) accounts for all 23 distinct registered coverage records. Measurements remain associated with exact compiled inventory and denominator, including backend-specific paths and shared dependencies. For example:

| Evaluated source scope | Measured line coverage | Evidence |
|---|---:|---|
| RCS scalar, each round profile (combined original and supplemental) | 984/984 (100%) | [Coverage](Components/RCS/Results/coverage.json) |
| CSX scalar, each round profile | 265/266 (99.62%) | [Coverage](Components/CSX/Results/coverage.json) |
| Keccak GCC scalar | 3,266/3,273 (99.79%) | [Family report](Components/Keccak/README.md#coverage) |
| Keccak GCC AVX2 | 3,727/3,735 (99.79%) | [Platform report](Components/Keccak/Results/Supplemental/PlatformQualification.md) |
| Keccak GCC AVX512 | 4,351/4,360 (99.79%) | [Platform report](Components/Keccak/Results/Supplemental/PlatformQualification.md) |
| Keccak GCC ARM64 NEON | 3,542/3,549 (99.80%) | [Platform report](Components/Keccak/Results/Supplemental/PlatformQualification.md) |
| TLS 1.3 (20 implementation files) | 7,373/9,624 (76.61%) | [Coverage](Components/TLS13/Results/coverage.json) |
| Encoding and X.509 joint GCC baseline (28 files) | 7,617/14,960 (50.92%) | [Coverage](Components/X509/Results/coverage.json) |

The [machine-readable coverage register](Common/Reports/CoverageReconciliation/coverage-reconciliation.json) retains the measurement details, including source, line and branch denominators. The individual compiled inventories are not a library-wide coverage union.

### Library-wide implementation review

The [implementation review](Common/Reports/ImplementationReview/README.md) independently verified all 181 registered production translation-unit identities, covering 10,125,116 source bytes and 204,005 physical source lines. The review reconciled 158 source identities to qualification revisions and established the source baseline and initial structural/contract assessment. The [source review register](Common/Reports/ImplementationReview/source-review-register.json) records the exact blob identifiers.

### Analytical evidence reconciliation

The [analytical review](Common/Reports/AnalyticalReview/README.md) independently verified 76 catalogue evidence documents and 233 analytical test records, reconciling 509 structured observations. The [analytical register](Common/Reports/AnalyticalReview/analytical-evidence-register.json) preserves completed verification outcomes, statistical observations, controls and compiled-code evidence as separate categories.

### Design and protocol security evidence

The [design and protocol review](Common/Reports/DesignProtocolReview/README.md) reconciled 272 distinct evidence files, 289 component and master claims in its reviewed catalogue, 1,140 distinct supporting test identifiers and 88 cryptographic dependency relationships. The [design evidence register](Common/Reports/DesignProtocolReview/design-evidence-register.json) links each reviewed claim to the recorded supporting evidence and applicability conditions.

## Evidence inheritance and interpretation

QSC constructions share underlying cryptographic implementations and utility services. The Keccak permutation supports SHA-3, SHAKE, cSHAKE and KMAC; AES HBA uses KMAC or HKDF/HMAC; RCS and CSX use cSHAKE/KMAC and shared memory and integer utilities. Component qualification evaluates each construction's distinct framing, state and lifecycle contracts in addition to the reusable primitive evidence.

The [dependency map](dependency-map.json) specifies the conditions for inheriting evidence: matching relevant source, build configuration and compatible model assumptions. The [claim register](claims.json) records the actual established properties and their supporting tests. Statistical evidence, model verification and native instruction inspection are complementary and each retains its evaluated scope. The [technical security assessment requirements](Common/Technical-Security-Assessment.md) define the component acceptance criteria.

## Qualification sources and revision provenance

Every registered subject is represented below. The production source baselines and additional AES, Keccak and event qualification references are exact immutable commit links. Individual execution records retain their precise harness and workflow revisions, compiler settings, binary identities and artifact references. The [master index](index.json) identifies the registered source baselines and additional campaign revisions separately; [source reconciliation](Common/Reports/ImplementationReview/README.md) identifies matches to the reviewed production inventory.

| Qualification subject | Registered source revision(s) | Traceability |
|---|---|---|
| AES | Current [`59c71450e00eb0d336fd5fe373176447df57e377`](https://github.com/QRCS-CORP/QSC/commit/59c71450e00eb0d336fd5fe373176447df57e377); original [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880) | [AES execution history](Components/AES/Results/README.md) · [Current qualification register](Components/AES/Results/current-qualification.json) |
| Keccak: SHA-3, SHAKE, cSHAKE, KMAC/KMACXOF | Scalar [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880); hosted core [`867b83da22e208113b409a0ec67adbc2f5f97fdf`](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf); platform extension [`e75a1af6fd2ec58b138da176a0e74cfd1d051b4e`](https://github.com/QRCS-CORP/QSC/commit/e75a1af6fd2ec58b138da176a0e74cfd1d051b4e) | [Family execution matrix](Components/Keccak/README.md) · [Platform register](Components/Keccak/Results/Supplemental/platform-qualification.json) |
| RCS | [`6b9f223b84b0614557d4051892786a0fcdbaa914`](https://github.com/QRCS-CORP/QSC/commit/6b9f223b84b0614557d4051892786a0fcdbaa914) | [Results](Components/RCS/Results/results.json) |
| CSX | [`023889ab3573c1be6fb4bb340aa5bbe59f4fa407`](https://github.com/QRCS-CORP/QSC/commit/023889ab3573c1be6fb4bb340aa5bbe59f4fa407) | [Results](Components/CSX/Results/results.json) |
| SHA-2, HMAC, HKDF, PBMAC1 | [`8d2ed568276a8009cf4bea8181640ee149c71a46`](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) | [Shared results](Components/SHA2/Results/results.json) |
| ChaCha, Poly1305, SCB, QMAC | [`8d2ed568276a8009cf4bea8181640ee149c71a46`](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) | [ChaCha/Poly1305](Components/ChaCha/Results/results.json) · [SCB](Components/SCB/Results/results.json) · [QMAC](Components/QMAC/Results/results.json) |
| Entropy, CSG, HCG, SecureRandom | [`4889ff080750cbbe490b18253040201a38863736`](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) | [Shared results](Components/Entropy/Results/results.json) |
| Utilities, system utilities, threading, networking, hardware providers | [`4889ff080750cbbe490b18253040201a38863736`](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736); event regression [`95da7e6a5e56605517c387ffa4cd82b941939cd4`](https://github.com/QRCS-CORP/QSC/commit/95da7e6a5e56605517c387ffa4cd82b941939cd4) | [Utilities](Components/Utilities/Results/results.json) · [System](Components/SystemUtilities/Results/results.json) · [Threading](Components/Threading/Results/results.json) · [Networking](Components/Networking/Results/results.json) · [Providers](Components/HardwareProviders/Results/results.json) |
| ML-KEM | [`c7a37bcfe3c845ebdf039fd6ba23dde72f5b5aa7`](https://github.com/QRCS-CORP/QSC/commit/c7a37bcfe3c845ebdf039fd6ba23dde72f5b5aa7) | [Results](Components/ML-KEM/Results/results.json) |
| ML-DSA | [`20bf169bd9d64af6b904e633bc97cb7674ca31fa`](https://github.com/QRCS-CORP/QSC/commit/20bf169bd9d64af6b904e633bc97cb7674ca31fa) | [Results](Components/ML-DSA/Results/results.json) |
| FrodoKEM, SLH-DSA | [`0b0971465700d73aa1bc27854e97826b07871cbf`](https://github.com/QRCS-CORP/QSC/commit/0b0971465700d73aa1bc27854e97826b07871cbf) | [FrodoKEM](Components/FrodoKEM/Results/results.json) · [SLH-DSA](Components/SLH-DSA/Results/results.json) |
| Prime-field, Edwards and Montgomery elliptic curves | [`edaab8bed402a08d1c2716492545553abf59afb0`](https://github.com/QRCS-CORP/QSC/commit/edaab8bed402a08d1c2716492545553abf59afb0) | [Shared results](Components/ECC-P/Results/results.json) |
| HQC native campaign | [`edaab8bed402a08d1c2716492545553abf59afb0`](https://github.com/QRCS-CORP/QSC/commit/edaab8bed402a08d1c2716492545553abf59afb0) | [Verified HQC provenance](Common/Reports/HQCNativeQualification/results.json) |
| Encoding, ASN.1, X.509 | [`71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef`](https://github.com/QRCS-CORP/QSC/commit/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef) | [Encoding results](Components/Encoding/Results/results.json) · [X.509 results](Components/X509/Results/results.json) |
| TLS 1.3 | [`14d2dc39f796b82a447325c2654658ba543cba12`](https://github.com/QRCS-CORP/QSC/commit/14d2dc39f796b82a447325c2654658ba543cba12) | [Results and executed revisions](Components/TLS13/Results/results.json) |

## Primary evidence and reproduction

The repository provides a direct navigation path from the component report to its test index, individual JSON records, execution settings and primary artifact register. For a specific result:

1. Open the [component catalogue](#qualified-technology-catalogue) and select the relevant primitive or protocol.
2. Use its test index or search the [master JSON catalogue](index.json) for the stable identifier.
3. Follow the individual record to the exact source revision, runner, configuration, expected outcome, observed result and primary artifact/member reference.
4. Inspect or reproduce the documented configuration using the corresponding runner and input artifacts. Verify the recorded archive and member digests.

Original primary evidence is preserved with its execution identity and SHA-256 digest. Examples include [AES current execution evidence](Components/AES/Results/README.md), [Keccak supplemental archive index](Components/Keccak/Results/Supplemental/archive-index.json), [RCS archives](Components/RCS/Results/Archives/), [CSX archives](Components/CSX/Results/Archives/), [ML-KEM artifacts](Components/ML-KEM/Results/artifacts.json), [ML-DSA artifacts](Components/ML-DSA/Results/artifacts.json) and [TLS artifacts](Components/TLS13/Results/artifacts.json). The component registers identify separately retained artifacts and exact archive members wherever the primary ZIP is not stored in this tree.

## Integrity and publication status

The [integrity review](integrity-review.json), repository [SHA-256 manifest](SHA256SUMS) and component archive registers establish the identity of published and retained evidence. From the Assurance directory, repository-present files can be checked with:

```sh
sha256sum -c SHA256SUMS
```

The [legacy delivery manifest](legacy-primary-delivery.SHA256SUMS) retains the original archive identity register; the [extended RCS review manifest](Components/RCS/REVIEW-SHA256SUMS) and component result registers preserve earlier evidence identities. Historical execution provenance is maintained alongside the accepted campaign results. The lifecycle review reconciled 207 restored Keccak paths against the historical manifest and identified all 25 original AES ZIPs as available through their recorded Actions runs with matching metadata digests and sizes. The [archive retention register](Common/Reports/StatusReconciliation/aes-archive-retention.json) identifies retained repository logs and the original ZIP preservation procedure. Current AES solver verification evidence and analyzer results are recorded in the [current qualification register](Components/AES/Results/current-qualification.json).

The [publication checksums](../Assurance-Reports/SHA256SUMS) cover the editorial guides separately. The [1 January 2027 publication baseline](https://github.com/QRCS-CORP/QSC/tree/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance) preserves the earlier catalogue bytes. The original campaign registers and the dated audit inventories describe their own revisions.

## Consolidated release qualification and publication

The [consolidated release qualification assessment](Common/Reports/ReleaseQualification/README.md) integrates the recorded production inventory, functional evidence, coverage reconciliation, source review, analytical evidence and design review. The [release assessment register](Common/Reports/ReleaseQualification/release-assessment.json) specifies the documentary and engineering acceptance dispositions for the evaluated scope. The [current qualification register](qualification-status.json) separates publication state, execution results, analytical evidence and technical acceptance for every indexed subject. Library-wide technical release acceptance remains tracked in the release assessment register.

The [Assurance-wide literature audit](Common/Reports/ReleaseQualification/assurance-readme-audit.json) and [editorial reconciliation register](Common/Reports/ReleaseQualification/editorial-reconciliation.json) document publication review and evidence integrity under QRCS-CLIPS.

## Related technical documentation

| Resource | Description |
|---|---|
| [QSC library README](../README.md) | Library capabilities, API and build information, native platform qualification and commercial integration |
| [QSC API documentation](https://qrcs-corp.github.io/QSC/) | Public implementation interface and module reference |
| [QSC technical specification](https://www.qrcscorp.ca/documents/qsc_specification.pdf) | Library algorithms and architecture |
| [QSC Technical Qualification Report](../docs/pdf/qsc_technical_qualification_report_2026-11-06.pdf) | Native offline qualification evidence |
| [QSC ACVTS Qualification Report](../docs/pdf/qsc_acvts_qualification_report.pdf) | NIST ACVTS Demo results and source-pinned vector-set evidence |
| [Master machine-readable catalogue](index.json) | Subject, test and evidence indexing |

The QSC assurance publication follows QSA-INF-02 and QSA-INF-02-PUB. This publication brings the recorded engineering results, analytical methods and supporting records together for technical review and reproducible evaluation.
