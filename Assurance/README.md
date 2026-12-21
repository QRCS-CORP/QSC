# QSC Cryptographic Assurance and Verification Evidence

QRCS Corporation maintains a traceable cryptographic implementation assurance programme for QSC. Independent reference testing, memory and arithmetic instrumentation, source coverage, static analysis, statistical timing measurements, bounded C-model verification and relational machine-code verification establish complementary evidence about each evaluated implementation. Every component report identifies the exact scope, method, settings, result and primary evidence, with direct access to the original execution artifacts.

**Qualification sources:** AES current: [`59c71450e00eb0d336fd5fe373176447df57e377`](https://github.com/QRCS-CORP/QSC/commit/59c71450e00eb0d336fd5fe373176447df57e377); historical AES and Keccak family: [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880); RCS: [`6b9f223b84b0614557d4051892786a0fcdbaa914`](https://github.com/QRCS-CORP/QSC/commit/6b9f223b84b0614557d4051892786a0fcdbaa914); CSX: [`023889ab3573c1be6fb4bb340aa5bbe59f4fa407`](https://github.com/QRCS-CORP/QSC/commit/023889ab3573c1be6fb4bb340aa5bbe59f4fa407). Current Keccak: [`867b83da22e208113b409a0ec67adbc2f5f97fdf`](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf). Individual component records identify the executed assurance revisions and applicable configurations.

[Machine-readable catalogue](index.json) · [Claim register](claims.json) · [Applicability](applicability.json) · [Dependencies](dependency-map.json) · [Integrity review](integrity-review.json) · [SHA-256 manifest](SHA256SUMS)

## Qualified technology catalogue

| Primitive or family | Evaluated scope | Campaign status | Detailed evidence |
|---|---|---|---|
| Advanced Encryption Standard and associated modes | AES-128, AES-256, ECB, CBC, CTR-BE, CTR-LE, GCM, HBA-256, PKCS#7 | 26/26 current jobs successful; scoped analytical review | [Report](Components/AES/README.md) · [Test index](Components/AES/Results/README.md) |
| SHA-3 and Keccak-f[1600] | SHA3-256, SHA3-512, SHA3-128 extension, Keccak-f[1600] | Core qualification accepted; historical scalar and current native evidence | [Report](Components/SHA3/README.md) · [Test index](Components/SHA3/Results/README.md) |
| SHAKE extendable-output functions | SHAKE128, SHAKE256, SHAKE512 extension, applicable scalar/native x4/x8 | Core qualification accepted; historical scalar and current native evidence | [Report](Components/SHAKE/README.md) · [Test index](Components/SHAKE/Results/README.md) |
| cSHAKE customizable extendable-output functions | cSHAKE128, cSHAKE256, cSHAKE512 extension | Core qualification accepted; historical scalar and current native evidence | [Report](Components/CSHAKE/README.md) · [Test index](Components/CSHAKE/Results/README.md) |
| KMAC and KMACXOF message authentication | KMAC128/256/512, KMACXOF128/256/512, applicable scalar/native fixed-output x4/x8 | Core qualification accepted; historical scalar and current native evidence | [Report](Components/KMAC/README.md) · [Test index](Components/KMAC/Results/README.md) |
| Rijndael Cipher Stream (RCS) | RCS-256/512; default 14/21 and extended 22/30 rounds; authenticated scalar, AES-NI, VAES and ARM profiles | Implementation and supplemental execution complete; scoped evidence integrated; full design and semantic acceptance held | [Report](Components/RCS/README.md) · [Test index](Components/RCS/Results/README.md) · [Extended analysis](Components/RCS/Extended-Analysis/README.md) |
| CSX authenticated stream cipher | CSX-512; default 20 and extended 40 rounds; scalar, AVX2, AVX-512 and ARM64 profiles | All 42 intended jobs completed after targeted infrastructure retry; scoped evidence integrated; full formal-design and transitive acceptance held | [Report](Components/CSX/README.md) · [Test index](Components/CSX/Results/README.md) · [Extended analysis](Components/CSX/Extended-Analysis/README.md) |
| SHA-2 secure hash family | SHA-256, SHA-384, SHA-512 | 39/39 shared QSA-02 jobs successful; scoped evidence integrated | [Report](Components/SHA2/README.md) · [Test index](Components/SHA2/Results/README.md) |
| HMAC keyed message authentication | HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512 | 39/39 shared QSA-02 jobs successful; scoped evidence integrated | [Report](Components/HMAC/README.md) · [Test index](Components/SHA2/Results/README.md) |
| HKDF extract-and-expand key derivation | HKDF-SHA-256, HKDF-SHA-384, HKDF-SHA-512 | 39/39 shared QSA-02 jobs successful; scoped evidence integrated | [Report](Components/HKDF/README.md) · [Test index](Components/SHA2/Results/README.md) |
| PBMAC1 password-based message authentication | PBKDF2-HMAC and PBMAC1 SHA-256/384/512 | 39/39 shared QSA-02 jobs successful; scoped evidence integrated | [Report](Components/PBMAC1/README.md) · [Test index](Components/SHA2/Results/README.md) |
| Entropy collection and platform random providers | ACP, CJP, RDP, CSP, ETR | Scoped implementation qualification complete; transitive acceptance held | [Report](Components/Entropy/README.md) · [Test index](Components/Entropy/Results/README.md) |
| Cryptographic Sponge Generator | CSG, XDRBG-256 candidate, SHAKE256 | Scoped implementation qualification complete; transitive acceptance held | [Report](Components/CSG/README.md) · [Test index](Components/Entropy/Results/README.md) |
| HMAC Cryptographic Generator | HCG, HMAC-DRBG SHA-512 | Scoped implementation qualification complete; transitive acceptance held | [Report](Components/HCG/README.md) · [Test index](Components/Entropy/Results/README.md) |
| Secure random services | SecureRandom, secrand | Scoped implementation qualification complete; transitive acceptance held | [Report](Components/SecureRandom/README.md) · [Test index](Components/Entropy/Results/README.md) |
| ChaCha20 and ChaCha20-Poly1305 | ChaCha stream, legacy and RFC 8439 key profiles, Poly1305 and authenticated record processing; tested native, timing, dynamic and bounded formal configurations | 29/29 shared campaign jobs successful; retained scoped evidence | [Report](Components/ChaCha/README.md) · [Test index](Components/ChaCha/Results/README.md) |
| Poly1305 message authenticator | ChaCha stream, legacy and RFC 8439 key profiles, Poly1305 and authenticated record processing; tested native, timing, dynamic and bounded formal configurations | 29/29 shared campaign jobs successful; retained scoped evidence | [Report](Components/Poly1305/README.md) · [Test index](Components/ChaCha/Results/README.md) |
| SCB cost-based key derivation and generation | SCB-256 and SCB-512 cost-based KDF and stateful generation; independent references, lifecycle, bounded allocation, public cost model and selected scalar verification | 30/30 shared campaign jobs successful; retained scoped evidence | [Report](Components/SCB/README.md) · [Test index](Components/SCB/Results/README.md) |
| QMAC polynomial message authenticator | QMAC 256-bit field multiplication and full-width tags, cSHAKE256-derived subkeys, framing, native scalar and accelerated paths and selected scalar formal targets | 28/28 shared campaign jobs successful; retained scoped evidence | [Report](Components/QMAC/README.md) · [Test index](Components/QMAC/Results/README.md) |
| Memory, integer and configuration foundations | memutils, intutils, donna128, transpose, cpuidex | 10/10 initial and 26/26 supplemental targets passed; scoped evidence retained | [Report](Components/Utilities/README.md) · [Test index](Components/Utilities/Results/README.md) |
| General utilities and data structures | arrayutils, collection, list, queue, qsort, strings, files, folders, console, system, timestamps and timers | 7/7 initial and 6/6 supplemental targets passed; scoped evidence retained | [Report](Components/SystemUtilities/README.md) · [Test index](Components/SystemUtilities/Results/README.md) |
| Asynchronous execution and threading | async, event, threadpool, mutex and joined task contracts | 8/8 initial and 7/7 supplemental targets passed; scoped evidence retained | [Report](Components/Threading/README.md) · [Test index](Components/Threading/Results/README.md) |
| Networking and socket services | IPv4/IPv6 address representation, local transport, readiness wakeup, ownership and idle IOCP | 8/8 initial and 14/14 supplemental targets passed; scoped evidence retained | [Report](Components/Networking/README.md) · [Test index](Components/Networking/Results/README.md) |
| Hardware providers and PKCS#11 | Synthetic provider contracts, PKCS#11 fixtures and SoftHSM, selected TLS signer adapters | 7/7 initial and 14/14 supplemental targets passed; scoped evidence retained | [Report](Components/HardwareProviders/README.md) · [Test index](Components/HardwareProviders/Results/README.md) |
| ML-KEM (Kyber) key encapsulation | ML-KEM-512/768/1024, Kyber-1280 extension; qualified and selected APIs; scalar, AVX2, AVX-512 and ARM64 | 32/32 jobs successful; scoped evidence retained | [Report](Components/ML-KEM/README.md) · [Test index](Components/ML-KEM/Results/README.md) |
| ML-DSA (Dilithium) digital signatures | ML-DSA-44/65/87 pure-message APIs, deterministic and hedged modes; scalar, AVX2, AVX-512 and ARM64 | 29/29 jobs successful; scoped evidence retained | [Report](Components/ML-DSA/README.md) · [Test index](Components/ML-DSA/Results/README.md) |
| FrodoKEM key encapsulation | FrodoKEM-640/976/1344-SHAKE qualified and generic APIs; scalar, AVX2, AVX-512 and ARM64 | 18/18 accepted native jobs successful; extended acceptance held | [Report](Components/FrodoKEM/README.md) · [Test index](Components/FrodoKEM/Results/README.md) |
| SLH-DSA digital signatures | SLH-DSA SHAKE six FIPS 205 parameter sets; QRCS SHAKE-512s extension and four selected compatibility profiles; native scalar, AVX2, AVX-512 and ARM64 | 29/29 jobs successful; scoped evidence retained | [Report](Components/SLH-DSA/README.md) · [Test index](Components/SLH-DSA/Results/README.md) |
| Prime-field elliptic curves (ECDH and ECDSA) | P-256, P-384, P-521; generic and explicit APIs; native, portable and accelerated profiles | 18/18 shared native jobs successful; scoped native/reference evidence retained; extended proof acceptance held | [Report](Components/ECC-P/README.md) · [Test index](Components/ECC-P/Results/README.md) |
| Edwards and Montgomery elliptic curves (EdDH and EdDSA) | X25519, X448, Ed25519, Ed448; generic and explicit APIs; assessed native profiles | 18/18 shared native jobs successful; scoped native/reference evidence retained; extended proof acceptance held | [Report](Components/ECC-Edwards/README.md) · [Test index](Components/ECC-P/Results/README.md) |

| Encoding, ASN.1 and object identifiers | Base64, hexadecimal, BER/DER, PEM, OID and selected capacity/fixture contracts | Scoped native, reference and bounded contract evidence integrated; full acceptance held | [Report](Components/Encoding/README.md) · [Test index](Components/Encoding/Results/README.md) |
| X.509 certificate and key infrastructure | Certificate, CSR, CRL, validation policy, PKCS #8/#12, classical and selected PQ signature profiles; cleanup and storage lifecycle | Scoped regression, lifecycle and bounded erasure evidence integrated; full acceptance held | [Report](Components/X509/README.md) · [Test index](Components/X509/Results/README.md) |
| TLS 1.3 | Native regression; selected independent OpenSSL interoperability; compiler, sanitizer and architecture qualification | Scoped execution evidence integrated; remaining qualification held | [Report](Components/TLS13/README.md) · [Test index](Components/TLS13/Results/README.md) |

[Consolidated Keccak family report](Components/Keccak/README.md) links the shared permutation and the four construction-specific campaigns. Other QSC primitives are not designated qualified by this catalogue.

## Technical security assessments

The assurance programme evaluates both cryptographic design and implementation. The [RCS final technical security assessment](Components/RCS/README.md#final-technical-security-assessment) records a positive, evidence-led judgement of RCS as a well-designed and rigorously engineered AEAD construction under its specified assumptions and operating requirements. The assessment distinguishes demonstrated implementation properties and established mathematical results from conditional construction-security arguments and remaining formal obligations.

The [RCS extended analytical review](Components/RCS/Extended-Analysis/README.md) adds conservative individual-trail bounds for all four profiles, a conditional fixed-framing construction-security argument, and binary reconciliation across all 26 original release profiles. The nonlinear diffusion bounds, matched release instruction bytes and inspected comparison/erasure leaves provide additional positive evidence. The original review records remaining aggregate cryptanalytic, real chained-authentication and complete interprocedural semantic obligations; publication of this supplement does not promote those obligations to accepted claims.

The [CSX final technical security assessment](Components/CSX/README.md#final-technical-security-assessment) records a positive evidence-led assessment of its authenticated ARX design and implementation. The [extended analytical review](Components/CSX/Extended-Analysis/README.md) documents reversible-core properties, empirical diffusion at 20 and 40 rounds, exact integer-model obligations, a conditional keyed feed-forward and online-authentication security argument, and comparison/erasure leaf inspection across all 22 original release profiles. Quantitative ARX cryptanalytic margins, the real chained-state security reduction and full transitive semantic assessment remain open.

The [SCB](Components/SCB/README.md) and [QMAC](Components/QMAC/README.md) publications retain their executed qualification and mathematical model evidence with scope-specific technical assessments. Full design and semantic acceptance remains governed by the [technical security assessment requirement](Common/Technical-Security-Assessment.md).

## Qualification metrics

| Measure | Keccak family QSA-01 | AES QSA-03 |
|---|---:|---:|
| Functional case/record executions (release and instrumented builds) | 34,558 | 212,316 |
| Named functional groups per build | 59 across four subjects | 14 core; 16 extended |
| Timing target IDs, excluding controls | 25 | 16 |
| CBMC target IDs, excluding controls | 25 | 8 |
| BINSEC target IDs, excluding controls | 23 | 8 |
| Extended compiler/backend jobs | Scalar campaign | 11/11 |
| Extended timing jobs | Not part of QSA-01 | 8/8 |
| Consolidated extended total jobs | Not comparable | 21/21 |

AES also recorded 9,369 extended coverage reference-record executions. Across the original seven component pages, 307 stable test identifiers resolve to 1,885 indexed execution records; the shared QSA-02 campaign adds 52 stable identifiers and 741 indexed evidence records, including controls, repeated profiles, superseded executions and analysis records. RCS contributes 45 stable identifiers and 446 indexed execution records (409 current-selected, 37 superseded). CSX contributes 30 stable identifiers and 311 indexed evidence records. Counts retain their original units. Case executions, test groups, timing observations, proof properties and CI jobs are not combined into a synthetic test total. The six original AES CBMC target outcomes are recovered from the retained CI transcript; their original solver archive was unavailable.

### Keccak family current qualification

The corrected [hosted run](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) completed 10/10 core profiles and **1,357/1,357** named group executions: 276 SHA3, 414 SHAKE, 207 cSHAKE and 460 KMAC/KMACXOF. The accepted matrix comprises 590 release, 590 sanitizer and 177 coverage executions across 23 profile/mode combinations. Historical scalar evidence retains 34,558 registered deterministic subcases, 25 timing targets, 25 bounded CBMC targets (123,990 reported successful property-check outcomes) and 23 BINSEC relational targets. The local supplemental 472/472 groups are separately retained. Units are not combined.

[Family report](Components/Keccak/README.md) · [Original supplemental archives](Components/Keccak/Results/Supplemental/README.md) · [Acceptance register](Components/Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json)

### AES current qualification (QSA-03)

The current source-pinned campaign completed six workflows and 26 intended jobs across eleven compiler/backend profiles. All 764 release and sanitizer named group executions passed. All 58 production timing target/profile executions remained below threshold 10 (maximum absolute t-statistic 3.621476); all 18 synthetic timing controls qualified. Eight distinct CBMC and eight distinct BINSEC production target IDs have verified results. The current GCC core and extended scalar analyzer executions recorded zero diagnostics.

[Component report](Components/AES/README.md) · [Current workflow evidence](Components/AES/Results/README.md#current-qualification-executions) · [Technical assessment](Components/AES/Analysis/README.md)

The preceding comparative table retains historical campaign counts; the current results are not added to those counts.

### RCS qualification (QSA-04)

| Measurement | Recorded outcome |
|---|---:|
| Compiler/backend/round profiles | 26 |
| Release and instrumented executions | 52 |
| Frozen known-answer case executions | 1,040 |
| Independent reference-record executions | 2,912 |
| Named functional/state group executions | 260 |
| Fuzz executions | 200,000 |
| Independent-context concurrent transactions | 2,048 |
| Target timing observations | 7,998,240 |
| Maximum target absolute t-statistic | 4.297904 |
| CBMC target executions / successful target property-check outcomes | 6 / 38,838 |
| BINSEC target executions | 4 |
| Reference round algebra / Z3 obligations | 4 / 9 |
| Original scalar line coverage (each profile) | 979/984 |
| Original plus supplemental scalar line coverage (each profile) | 984/984 |
| Original scalar branches taken | 145/182 |
| Performance backend profiles | 6 |
| Supplemental negative-path test executions | 8 |
| Original and supplemental primary archives | 60 |

The consolidated run completed 31/31 jobs; formal/extended 13/13, platform/performance 8/8, selected targets 2/2, and supplemental closeout 5/5. Counts overlap and are not added as unique tests. [RCS results](Components/RCS/Results/results.json) · [Coverage](Components/RCS/Results/coverage.json) · [Primary evidence](Components/RCS/Results/README.md).

### CSX qualification (QSA-05A)

| Measurement | Recorded outcome |
|---|---:|
| Compiler/backend/round profiles | 22 |
| Release and instrumented executions | 44 |
| Frozen chained known-answer record executions | 88 |
| Independent reference-record executions | 1,232 |
| Named functional/state group executions | 220 |
| Fuzz executions | 200,000 |
| Independent-context concurrent transactions | 1,024 |
| Target timing observations | 7,998,240 |
| Maximum target absolute t-statistic | 2.796936 |
| CBMC target executions / successful target property-check outcomes | 4 / 19,344 |
| BINSEC target executions | 2 |
| Inverse-core trials / empirical diffusion observations | 512 / 32,768 |
| Exact integer-model obligations | 3 |
| Scalar source line coverage (each profile) | 265/266 |
| Scalar branches taken at least once | 59/80 |
| Performance backend profiles | 5 |
| Original release binary identities reconciled | 22 |
| ELF instruction-byte rows / bytes verified | 79,816 / 334,990 |
| Comparison / erasure variants reviewed | 8 / 5 |
| Original and supplemental primary archives | 43 |

All 42 intended jobs completed successfully when the successful targeted AVX-512 performance retry replaces the original unavailable-CPU record. The historical infrastructure record remains retained. [CSX results](Components/CSX/Results/results.json) · [Coverage](Components/CSX/Results/coverage.json) · [Primary evidence](Components/CSX/Results/README.md).

### SHA-2 family qualification (QSA-02)

All 39 intended jobs completed following a targeted infrastructure retry. SHA-2, HMAC, HKDF and PBMAC1 share a source-pinned qualification matrix and independently discoverable component reports. [Results](Components/SHA2/Results/README.md) · [Analytical review](Components/SHA2/Analysis/README.md) · [Primary artifacts](Components/SHA2/Results/artifacts.json).

| Measure | Recorded outcome |
|---|---:|
| jobs | 39 |
| primary archives | 39 |
| github digest matches | 39 |
| internal manifest entries verified | 922 |
| implementation profiles | 17 |
| release and sanitizer builds | 34 |
| release sanitizer named groups | 442 |
| coverage named groups | 104 |
| gcc static profiles | 8 |
| static warnings | 0 |
| timing target executions | 16 |
| timing target observations | 16,796,304 |
| maximum target absolute t | 3.452866 |
| cbmc target executions | 5 |
| cbmc successful target properties | 33,636 |
| binsec target executions | 3 |
| fuzz executions | 100,000 |
| performance profiles | 8 |
| performance measurement sets | 96 |
| release binary identities | 17 |
| instruction byte rows | 268,961 |
| instruction bytes | 1,092,326 |
| comparison erasure leaf rows | 1,512 |
| stable test ids | 52 |
| indexed execution records | 741 |

### Randomness qualification (QSA-06A / QSA-06B)

Entropy providers, CSG, HCG and SecureRandom completed the registered implementation qualification. The shared campaign records 372 passing named executions, 12 unavailable RDP observations, two non-applicable Darwin status-failure observations and zero failed named executions. Independent reference output comparisons: 2,160; deterministic property cases: 20,480; instrumented fuzz executions: 50,000. Four bounded CBMC targets, four scalar relational BINSEC targets and four scalar Dudect timing target/profile measurements completed. All 36 original and retry archives and 891 internal manifest entries were verified. The 52 stable test IDs resolve to 416 execution records, including controls and the superseded CSG verification attempt. These counts retain their original units and are shared across all four component pages.

[Randomness results](Components/Entropy/Results/README.md) · [Retained archives](Components/Entropy/Results/retained-archives.json) · [Extended analysis](Components/Entropy/Extended-Analysis/README.md) · [Final-gate results](Components/Entropy/Results/final-gate-progress.json). Upstream QSA-13A/14A/14B acceptance remains separate; physical ETR qualification is conditional. No new execution is asserted by integration.

## Production code coverage reconciliation

The consolidated coverage review reconciles 23 distinct registered coverage records referenced across the component catalogue. Configuration-specific measurements and shared evidence accounting are maintained in the [production code coverage reconciliation report](Common/Reports/CoverageReconciliation/README.md) and its [machine-readable register](Common/Reports/CoverageReconciliation/coverage-reconciliation.json).

## Verification disciplines and test discovery

| Discipline | Evaluation purpose | Component evidence |
|---|---|---|
| FUNCTIONAL | Reference equivalence, known-answer, boundary and negative cases; instrumented build outcomes | [AES](Components/AES/README.md#functional-and-instrumented-qualification) · [SHA3](Components/SHA3/README.md#functional) · [SHAKE](Components/SHAKE/README.md#functional) · [CSHAKE](Components/CSHAKE/README.md#functional) · [KMAC](Components/KMAC/README.md#functional) · [RCS](Components/RCS/Results/Tests/QSA-RCS-FUNC-003.json) · [CSX](Components/CSX/Results/Tests/QSA-CSX-FUNC-002.json) |
| STATIC | GCC analyzer diagnostic register and disposition | [AES](Components/AES/README.md#static-analysis) · [SHA3](Components/SHA3/README.md#static) · [RCS](Components/RCS/Results/Tests/QSA-RCS-STATIC-001.json) · [CSX](Components/CSX/Results/Tests/QSA-CSX-STATIC-001.json) |
| COVERAGE | Source/function/branch measurements with exact denominators | [AES](Components/AES/README.md#source-coverage) · [SHA3](Components/SHA3/README.md#coverage) · [SHAKE](Components/SHAKE/README.md#coverage) · [CSHAKE](Components/CSHAKE/README.md#coverage) · [KMAC](Components/KMAC/README.md#coverage) · [RCS](Components/RCS/Results/Tests/QSA-RCS-COV-001.json) · [CSX](Components/CSX/Results/coverage.json) |
| TIMING | Dudect measurements and qualified controls | [AES](Components/AES/README.md#timing) · [SHA3](Components/SHA3/README.md#timing) · [SHAKE](Components/SHAKE/README.md#timing) · [CSHAKE](Components/CSHAKE/README.md#timing) · [KMAC](Components/KMAC/README.md#timing) · [RCS](Components/RCS/Results/Tests/QSA-RCS-CT-2.json) · [CSX](Components/CSX/Results/Tests/QSA-CSX-CT-2.json) |
| CBMC | Bounded C-model properties with exact models and unwinding obligations | [AES](Components/AES/README.md#cbmc) · [SHA3](Components/SHA3/README.md#cbmc) · [SHAKE](Components/SHAKE/README.md#cbmc) · [CSHAKE](Components/CSHAKE/README.md#cbmc) · [KMAC](Components/KMAC/README.md#cbmc) · [RCS](Components/RCS/Results/Tests/QSA-RCS-CBMC-002.json) · [CSX](Components/CSX/Results/Tests/QSA-CSX-CBMC-003.json) |
| BINSEC | Relational binary verification for selected entry points | [AES](Components/AES/README.md#binsec) · [SHA3](Components/SHA3/README.md#binsec) · [SHAKE](Components/SHAKE/README.md#binsec) · [CSHAKE](Components/CSHAKE/README.md#binsec) · [KMAC](Components/KMAC/README.md#binsec) · [RCS](Components/RCS/Results/Tests/QSA-RCS-BINSEC-001.json) · [CSX](Components/CSX/Results/Tests/QSA-CSX-BINSEC-002.json) |
| BINARY | Machine-code inventory and semantic review status | [AES](Components/AES/README.md#compiled-code-inspection) · [SHA3](Components/SHA3/README.md#binary) · [SHAKE](Components/SHAKE/README.md#binary) · [CSHAKE](Components/CSHAKE/README.md#binary) · [KMAC](Components/KMAC/README.md#binary) · [RCS](Components/RCS/Results/Tests/QSA-RCS-BINARY-001.json) · [CSX](Components/CSX/Results/Tests/QSA-CSX-BINARY-001.json) |
| FUZZ | Bounded coverage-guided testing of applicable interfaces | [AES](Components/AES/README.md#coverage-guided-fuzzing) · [RCS](Components/RCS/Results/Tests/QSA-RCS-FUZZ-001.json) · [CSX](Components/CSX/Results/Tests/QSA-CSX-FUZZ-001.json) |
| CONCURRENCY | Independent-context transactions | [RCS](Components/RCS/Results/Tests/QSA-RCS-THREAD-001.json) · [CSX](Components/CSX/Results/Tests/QSA-CSX-THREAD-001.json) |
| PERFORMANCE | Recorded throughput and initialization measurements | [RCS](Components/RCS/README.md#performance) · [CSX](Components/CSX/Results/performance.json) |
| DESIGN | Reference algebra, counter and key-slice models; formal argument review | [RCS design reconciliation](Components/RCS/Design/RECONCILIATION.md) · [CSX](Components/CSX/Design/RECONCILIATION.md) |

## Compiler and platform coverage

| Profile | AES release / instrumented | AES timing | Keccak QSA-01 | RCS QSA-04 |
|---|---|---|---|---|
| GCC Linux x86-64 scalar | Both HBA configurations, ASan/UBSan | Core KMAC; extended HKDF | Executed | Both rounds, release/instrumented, timing, coverage, selected formal |
| Clang Linux x86-64 scalar | Both configurations, ASan/UBSan | Extended HKDF | Not part of QSA-01 | Both rounds, release/instrumented, timing |
| GCC/Clang AES-NI, VAES-256, VAES-512 | Both configurations, ASan/UBSan | Extended KMAC | Not part of QSA-01 | Both rounds, release/instrumented |
| GCC/Clang ARM AES | Both configurations, ASan/UBSan | Not registered | Not part of QSA-01 | Both rounds, ARM and preconverted-key variants, release/instrumented |
| MSVC Windows x64 scalar | Both configurations, ASan | Not registered | Not part of QSA-01 | Both rounds, release/instrumented; supplemental release maps |

CSX separately covers GCC and Clang x86-64 scalar, AVX2 and AVX-512, ARM64 scalar and SIMD, and MSVC Windows x64 scalar, at both round counts. The original MSVC builds retain release maps and PDB records. Its four timing campaigns use GCC/Clang scalar profiles; selected bounded and relational models use scalar builds. [CSX release inventory](Components/CSX/Analysis/release-inventory.json).

The ten accepted core profiles comprise Linux GCC and Clang x86-64 AVX2/AVX512, Linux Clang x86-64 baseline, Linux GCC and Clang ARM64 NEON, and Windows MSVC x86-64 baseline/AVX2/AVX512. Historical GCC 14.2 scalar evidence is retained. Linux uses ASan/UBSan with leak detection; MSVC uses ASan. GCC native coverage is reported separately by compiled inventory. Optional hosted GCC unrolled and GCC/Clang ARM-SHA3 configurations were not dispatched; GCC unrolled passed locally. Three Visual Studio configuration audits compiled successfully, but their compiler logs did not establish the advertised accelerated architecture settings. Nine core CMake integration builds passed their registered smoke checks. Native timing and broader formal/binary verification, full branch feasibility disposition and dedicated fuzz qualification remain separate obligations.

Selected CBMC and BINSEC models are scalar. The functional and timing matrices do not imply that every formal target was verified across every compiler/backend. Individual records retain compiler versions, flags, CPU and architecture information, model settings and controls.

## Library-wide implementation review

The [production source review baseline](Common/Reports/ImplementationReview/README.md) establishes the verified identity of all 181 registered production translation units and reconciles source identities with the qualification catalogue. The [machine-readable source register](Common/Reports/ImplementationReview/source-review-register.json) provides revision-specific traceability.

## Analytical evidence reconciliation

The [analytical evidence reconciliation](Common/Reports/AnalyticalReview/README.md) consolidates the registered evidence accounting for timing, bounded verification and compiled-code review. The [machine-readable register](Common/Reports/AnalyticalReview/analytical-evidence-register.json) identifies 233 reconciled test records and their source provenance.

## Design and protocol security evidence

The [design and protocol evidence reconciliation](Common/Reports/DesignProtocolReview/README.md) consolidates the registered design records, 289 component and master claims, and 88 conditional dependency relationships. The [machine-readable register](Common/Reports/DesignProtocolReview/design-evidence-register.json) records evidence provenance and the reviewed claim and dependency accounting.

## Evidence inheritance and interpretation

The Keccak permutation supports the construction-specific hash, XOF and MAC interfaces. AES HBA uses KMAC or HKDF/HMAC with its own integration contracts. RCS uses cSHAKE for key expansion, KMAC for authentication and integer/memory utilities for state and lifecycle contracts. Twelve inspected RCS and dependency files match the tested RCS baseline, the earlier AES/Keccak baseline and the pre-integration master source. CSX uses the same cSHAKE, KMAC and utility dependency classes. Twelve inspected CSX and dependency source/header blobs match the tested source, the earlier AES/Keccak baseline and the integrated source. Inheritance remains conditional on configuration and claim assumptions; chained authentication and keyed feed-forward security require their own construction analysis. [Dependency records](dependency-map.json) define conditional evidence inheritance. The exact tested implementation, compiler configuration, and relevant binary/model compatibility govern applicability. Current-release source, header and build reconciliation is separate from execution acceptance.

## Primary evidence and reproduction

Select a component report, individual test ID, or the complete execution index to inspect recorded outcomes, runner, configuration and log links. The compact catalogue contains directly readable text and JSON. RCS retains all 60 original and supplemental archives directly under [its Results/Archives directory](Components/RCS/Results/Archives/). CSX retains all 43 original and supplemental archives in [its Results/Archives directory](Components/CSX/Results/Archives/). The historical delivery manifest recorded 232 omitted primary-evidence paths. All 207 Keccak entries have been restored byte-for-byte and included in the current manifest; the remaining 25 AES entries are outside this integration. The [legacy delivery manifest](legacy-primary-delivery.SHA256SUMS) remains unchanged as the original expected digest register. All 29 supplemental hosted Keccak ZIPs and the local supplemental archive are retained under [shared evidence](Components/Keccak/Results/Supplemental/README.md). Historical runner links are immutable; no existing runner paths have been changed.

## Consolidated release qualification and publication

The [consolidated release qualification assessment](Common/Reports/ReleaseQualification/README.md) integrates the registered assurance work packages, cross-platform evidence, component qualification dispositions and publication review. The [component literature audit](Common/Reports/ReleaseQualification/component-readme-audit.json) records the QRCS-CLIPS review of 34 component-level reports, including 8 revised reports, 97 corrected archive references and five repaired AES catalogue anchors. The [release register](Common/Reports/ReleaseQualification/release-assessment.json) identifies the accepted documentary scope and the remaining engineering acceptance criteria. The [Assurance-wide literature audit](Common/Reports/ReleaseQualification/assurance-readme-audit.json) extends the editorial review to all 134 registered READMEs, including supporting and historical evidence records.

## Integrity and publication status

The [integrity register](integrity-review.json) records independent archive digest and source-manifest verification. From the Assurance directory, `sha256sum -c SHA256SUMS` verifies the repository-present evidence manifest. The separate [legacy delivery manifest](legacy-primary-delivery.SHA256SUMS) identifies the previously omitted paths and expected hashes. The original RCS package's 776 manifest entries were independently verified before the integration README updates; its archive registers preserve 1,030 checked internal manifest entries. The [extended RCS review manifest](Components/RCS/REVIEW-SHA256SUMS) additionally preserves ten original substantive files and the original manifest; all eleven file identities were reconciled during integration. The CSX retention campaign verified 43 archive digests and 807 internal manifest entries; the component manifest and original archive blob identities were reconciled for integration. Each original artifact has an independent digest and its result/member references. Large artifacts can instead be retained as immutable release assets after reconciling the links and registers.

The Keccak family is accepted within its qualified historical scalar and ten corrected core profile scopes. Remaining optional and broader proof/configuration obligations are recorded in the [acceptance register](Components/Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json). AES completed the current source-pinned execution matrix with 26 successful jobs, clean current analyzer results and retained current CBMC evidence. The [AES technical assessment](Components/AES/Analysis/README.md) records the accepted current execution scope and distinguishes historical archival reconciliation from the remaining release-level analytical acceptance. RCS implementation and targeted supplemental execution are complete; its original and supplemental evidence is integrated with final design acceptance and full transitive machine-code review held. CSX implementation qualification and targeted execution are complete; scoped evidence is integrated with the remaining formal-design and transitive obligations held. No additional cryptographic execution is asserted by this publication operation.

## Related technical documentation

This publication architecture follows QSA-INF-02 and QSA-INF-02-PUB. The [QSC repository](https://github.com/QRCS-CORP/QSC) provides source, specifications and associated technical material.

## Foundation and system services

QSA-13A/B and QSA-14A/B/C recorded 40 initial and 67 supplemental passing target configurations after selective remediation and platform retries. The 107 targets are configuration executions, not unique assertions. Selected scalar utility contracts were verified in CBMC and BINSEC (four targets each); GCC and Clang timing screens retained 999,780 measurements per selected operation per compiler. The provider campaigns include independent SoftHSM/OpenSC interoperability and synthetic device contracts. Physical hardware, residual API coverage, concurrency and dependency acceptance remain scoped and open. The event disposal correction is separately identified by its qualified source blob.

| Component | Initial | Supplemental | Primary evidence |
|---|---:|---:|---|
| [Memory, integer and configuration foundations](Components/Utilities/README.md) | 10/10 | 26/26 | [Archive register](Components/Utilities/Results/artifacts.json) |
| [General utilities and data structures](Components/SystemUtilities/README.md) | 7/7 | 6/6 | [Archive register](Components/SystemUtilities/Results/artifacts.json) |
| [Asynchronous execution and threading](Components/Threading/README.md) | 8/8 | 7/7 | [Archive register](Components/Threading/Results/artifacts.json) |
| [Networking and socket services](Components/Networking/README.md) | 8/8 | 14/14 | [Archive register](Components/Networking/Results/artifacts.json) |
| [Hardware providers and PKCS#11](Components/HardwareProviders/README.md) | 7/7 | 14/14 | [Archive register](Components/HardwareProviders/Results/artifacts.json) |

The independent offline CAVP workflow triggered by the event source correction reported SLH-DSA compilation errors because the offline build included retired signature compilation units. The [source-inventory correction](https://github.com/QRCS-CORP/QSC/commit/0049add30e774eda6f4e6a38e5930ded142a036d) aligns the offline build with the native QSC inventory. The [replacement CAVP regression](https://github.com/QRCS-CORP/QSC/actions/runs/49474615679) completed all six Linux and Windows security-class 1, 3 and 5 configurations successfully, with a passing consolidated report. The reported verdict is OFFLINE PASS WITH COVERAGE GAPS; live NIST ACVP execution is outside this offline regression. Neither the original nor replacement CAVP run is counted in these foundation qualification targets. See the [threading assessment](Components/Threading/Analysis/README.md).

## Post-quantum KEM and signature qualification

The [HQC native qualification evidence reconciliation](Common/Reports/HQCNativeQualification/README.md) records the verified historical functional and sanitizer results and their source provenance.


ML-KEM and ML-DSA completed the source-pinned native, independent-reference and selected implementation-analysis campaigns. ML-KEM includes the separate Kyber-1280 extension; ML-DSA covers all three pure-message parameter sets and signing modes.

| Component | Successful jobs | Original archives | Indexed test IDs |
|---|---:|---:|---:|
| [ML-KEM](Components/ML-KEM/README.md) | 32 | 32 | 41 |
| [ML-DSA](Components/ML-DSA/README.md) | 29 | 29 | 32 |

The component reports identify selected formal and timing properties, retained compiler profiles, and outstanding semantic and dependency acceptance.

### FrodoKEM native conformance (QSA-07B)

[FrodoKEM](Components/FrodoKEM/README.md) completed 18 native release and sanitizer profiles, comprising 108 named functional group observations and 3,294 reference-derived record executions across all three SHAKE parameter sets. The 18 accepted archives and two superseded host preflight records are retained with integrity manifests. Extended analysis and inherited dependency acceptance remain held.

### SLH-DSA qualification (QSA-08B)

[SLH-DSA](Components/SLH-DSA/README.md) recorded 29 successful jobs; 694 native groups and 2,394 native case executions; 103 distinct public fixtures and 2,060 fixture executions, selected timing and formal observations, and 4,000 instrumented verification mutations. Extended semantic and inherited dependency acceptance remain held.

### Elliptic curve qualification (QSA-10A / QSA-10B)

[Prime-field ECDH and ECDSA](Components/ECC-P/README.md) and [Edwards and Montgomery EdDH and EdDSA](Components/ECC-Edwards/README.md) completed the shared native qualification matrix and selected extended-analysis campaign at production revision [`edaab8bed402a08d1c2716492545553abf59afb0`](https://github.com/QRCS-CORP/QSC/commit/edaab8bed402a08d1c2716492545553abf59afb0).

| Recorded measure | Outcome |
|---|---:|
| Current workflow jobs completed | 39/39 |
| Native named group executions / independent reference comparisons | 2,538 / 468 |
| Hosted timing screens without threshold crossing | 220 / 220 |
| Bounded SMT model counterexample queries resolved UNSAT | 18 / 18 |
| CBMC completed helper/control proofs | 4 |
| CBMC complete-call obligations | 25; resource limits reached |
| Corrected BINSEC bounded positive controls | 3/3 |
| Corrected whole-call binary proof attempts | 60; no complete proofs |
| Hosted primary archive digests / internal manifest entries verified | 43 / 3,070 |

Counts are shared across the two components and retain original units. Successful workflow execution is distinct from proof completion. Scope-specific language and aggregate incomplete-proof dispositions are documented in the [technical assessment](Components/ECC-P/Analysis/README.md), [result register](Components/ECC-P/Results/results.json) and [primary evidence archive register](Components/ECC-P/Results/artifacts.json). Full source-level formal verification, complete binary noninterference, and inherited dependency acceptance remain held.


### Encoding, ASN.1 and X.509 qualification (QSA-11A / QSA-11B)

[Encoding, ASN.1 and OIDs](Components/Encoding/README.md) and [X.509 certificate infrastructure](Components/X509/README.md) share a source-pinned campaign at production revision [`71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef`](https://github.com/QRCS-CORP/QSC/commit/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef).

| Recorded measure | Outcome |
|---|---:|
| Original native profiles / groups | 9/9; 160 (70 Encoding, 90 X.509) |
| Retained native regression profiles / groups | 8; 143 (63 Encoding, 80 X.509) |
| Synthetic cleanup profiles / groups | 3/3; 6 |
| Public-fixture native builds / groups | 3/3; 9 |
| Fixed public codec fixtures | 64 Base64 and 64 hex per build; 384 fixture executions |
| Lifecycle profiles / groups | 5/5; 25 |
| Production-bound CBMC targets / successful property-check outcomes | 2/2; 10,118 |
| CBMC controls qualified | 2/2 |
| Abstract capacity cases / lifecycle transitions | 18,513 / 4,374 |
| Joint GCC baseline coverage (28 files) | 7,617/14,960 lines; 4,743/13,483 branches |
| Original hosted archive digests / embedded manifest entries verified | 29 / 37 |
| Stable test IDs (including model and control records) | 34 |

The original native matrix includes Linux GCC/Clang (P1/P3/P5 where recorded), Windows MSVC and Apple Clang arm64. OpenSSL 3.0.13 correspondence is recorded on Linux, ASan/UBSan on the selected Linux builds, and selected GCC x86-64 erasure inspection provides binary-level evidence. The later native macOS rerun did not yield a retained result; subsequent cleanup and lifecycle macOS profiles passed, including the recovered final lifecycle artifact. Counts identify different execution units and overlapping campaigns; they are not combined as unique tests.

[Shared results](Components/X509/Results/results.json) · [Coverage](Components/X509/Results/coverage.json) · [Primary evidence](Components/X509/Results/artifacts.json) · [Technical assessment](Components/X509/Analysis/README.md). Scoped evidence is integrated; full parser fuzz, exported-API coverage disposition, comprehensive secret-flow/semantic analysis and dependency acceptance remain held. [TLS 1.3](Components/TLS13/README.md) qualification is integrated separately under QSA-12. No new cryptographic execution is represented by the publication consolidation.


### TLS 1.3 qualification (QSA-12)

[TLS 1.3](Components/TLS13/README.md) registers 186 stable test records, comprising 184 native cases and two independent interoperability role definitions. Ten functional jobs produced 1,840 passing case executions; seven independent OpenSSL executions covered six distinct role/profile combinations. The combined executed result is 1,847/1,847 PASS. Two AVX-512 preflight skips and the initial interoperability harness build failure are excluded from executed outcomes. Scoped evidence is integrated; remaining formal, bounded, dedicated robustness and coverage-path qualification remains held. [Results](Components/TLS13/Results/README.md) · [Analysis](Components/TLS13/Analysis/README.md) · [Primary evidence](Components/TLS13/Results/artifacts.json).
