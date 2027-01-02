# Transport Layer Security 1.3 | QSA-12

TLS 1.3 lets a client and server agree on a protected connection. The review checked both the decisions made during the handshake and what each peer received after sending application data.

All 184 native cases passed on each of ten profiles. Seven additional exchanges with OpenSSL passed, bringing the total to 1,847 case executions. Publication acceptance covers the tested roles and negotiated configurations. Other peers, trust policies and deployments retain their own requirements.

[Methods, results and conclusion](../../../Assurance-Reports/Components/TLS13.md) · [Qualification decision](../../qualification-status.json#L1073)

[Assurance catalogue](../../README.md) · [Execution evidence](Results/README.md) · [Technical assessment](Analysis/README.md) · [Claims](Results/claims.json)

## Qualification summary

QSC implements TLS 1.3 as an authenticated transport protocol for client and server applications. The qualification evaluates cryptographic operations, protocol processing, authentication, session lifecycle and transport integration through native regression testing, independent interoperability and instrumented execution.

All 184 native regression cases passed on each of ten executed profiles. Independent interoperability with OpenSSL 3.5.5 established authenticated connections and application-data exchange in both QSC roles across three cipher-suite, key-exchange and signature combinations.

| Qualification measure | Observed result |
|---|---:|
| Native regression cases / stages | 184 / 37 |
| Executed native profiles | 10 |
| Native case executions | 1,840 / 1,840 passed |
| Distinct OpenSSL role/profile combinations | 6 |
| Independent interoperability executions | 7 / 7 passed |
| Total native and interoperability case executions | 1,847 / 1,847 passed |
| TLS executable line coverage | 7,373 / 9,624 (76.61%) |
| Branches executed | 4,778 / 6,065 (78.78%) |
| Branch outcomes taken | 2,816 / 6,065 (46.43%) |
| Selected upstream source matches | 223 / 223 |
| TLS-specific compiler diagnostics in reviewed supplemental profiles | 0 |
| Reported sanitizer diagnostics in measured executions | 0 |

Production revision: [14d2dc39f796b82a447325c2654658ba543cba12](https://github.com/QRCS-CORP/QSC/commit/14d2dc39f796b82a447325c2654658ba543cba12). Last execution revision: [9ebc79dc2c91ca54581445148e1383d88d6ece7f](https://github.com/QRCS-CORP/QSC/commit/9ebc79dc2c91ca54581445148e1383d88d6ece7f).

## 1. Technology and implementation

TLS 1.3 establishes a protected application channel between communicating endpoints. QSC integrates handshake processing, key establishment and derivation, certificate and signature authentication, authenticated record protection, session management and socket-level transport services. The qualification evaluates these responsibilities both individually and in combination.

| Implementation area | Qualified scope |
|---|---|
| Record protection | AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305; framing, authenticated encryption and record processing |
| Classical key establishment | X25519, X448, P-256, P-384 and P-521 |
| Post-quantum key establishment | ML-KEM-512, ML-KEM-768 and ML-KEM-1024 primitive agreement in the native suite |
| Hybrid key establishment | X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 native agreement and hybrid processing |
| Signature operations | ECDSA P-256/P-384/P-521, Ed25519, Ed448 and ML-DSA-44/65/87 native signature operations |
| Identity and trust | X.509, certificate purpose and identity verification, signature processing and mutual authentication |
| Session and transport | Handshake negotiation, key updates, session tickets, resumption, extensions, socket policy and concurrent lifecycle handling |

The native primitive and protocol tests establish their respective registered contracts. External interoperability is evaluated separately at the connection level for the profiles listed in Section 4.

The standards and reference basis includes TLS 1.3, RFC 8448 handshake-derivation examples, the record constraints and hybrid-group references identified by the native tests, FIPS 203 (ML-KEM), and the ML-DSA certificate AlgorithmIdentifier contract identified by RFC 9881. See the [native test register](Results/README.md#native-regression-test-index) for the individual standards-based cases and [qualified production source](https://github.com/QRCS-CORP/QSC/tree/14d2dc39f796b82a447325c2654658ba543cba12/Source/QSC) for the implementation.

## 2. Test methodology and acceptance criteria

| Discipline | Method and acceptance objective |
|---|---|
| Native functional regression | Execute every registered case in each qualified profile; confirm the expected result for valid operations and controlled rejection for negative cases. |
| Reference vectors and agreement | Compare the registered derivation results and independent agreement or signature-operation expectations with the test references. |
| Independent interoperability | Establish an authenticated TLS 1.3 connection with OpenSSL using the selected profile and exchange application data successfully. |
| Dynamic instrumentation | Run the native suite with memory, undefined-behavior, leak and thread instrumentation in the registered profiles; review reported diagnostics. |
| Compiler diagnostics | Review TLS-specific diagnostics from the supplemental compilation profiles. |
| Coverage | Measure executed source lines and branches with GCC gcov to characterize the exercised control flow. |
| Dependency reconciliation | Compare the selected upstream source and header identities, maintaining the recorded acceptance conditions for each dependency. |

The [execution register](Results/README.md#execution-register) identifies each job and its result. The [individual test records](Results/README.md#native-regression-test-index) give the stable test identifiers and per-profile outcomes; the [artifact register](Results/artifacts.json) identifies the corresponding primary evidence.

## 3. Execution environment

The ten completed native profiles span Linux, Windows and macOS, with baseline, architecture-accelerated, diagnostic and sanitizer configurations.

| Executed profile | Native cases passed |
|---|---:|
| Ubuntu native regression | 184 / 184 |
| Windows native regression | 184 / 184 |
| GCC baseline | 184 / 184 |
| GCC coverage and diagnostics | 184 / 184 |
| Clang ASan/UBSan | 184 / 184 |
| MSVC baseline | 184 / 184 |
| GCC AVX2 | 184 / 184 |
| MSVC AVX2 | 184 / 184 |
| Clang TSan | 184 / 184 |
| macOS AppleClang ARM64 baseline | 184 / 184 |

The [execution register](Results/README.md#execution-register) links the exact runner jobs; compiler and profile settings are associated with their registered execution records. OpenSSL 3.5.5 was the independent Linux loopback peer.

The executed native profiles completed the registered regression cases. AVX-512 preflight eligibility is recorded separately in the [execution evidence](Results/README.md); the independent interoperability results below cover the completed OpenSSL campaign.

## 4. Results by discipline

### Native functional qualification

The 37 native stages contain 184 individually identified cases. The following groups organize the complete suite by implementation responsibility; each case passed in all ten executed profiles.

| Native stages | Test scope | Distinct cases | Passing executions |
|---|---|---:|---:|
| 1-8 | Protocol codecs, certificates, key updates, application exchange, resumption, handshake negotiation and reference key derivation | 14 | 140 |
| 9-13 | Public-key mapping, early-data derivation, signature encoding and verification, elliptic-curve agreement | 20 | 200 |
| 14-18 | End-to-end handshake, trust-store integration, pre-shared keys, multiple cipher suites and resumption policy | 5 | 50 |
| 19-25 | Socket configuration, ALPN, SNI, mutual authentication, negotiated parameters, tickets and application framing | 37 | 370 |
| 26-32 | Record processing, transport configuration and lifecycle, certificate validation, post-handshake processing and session resumption | 69 | 690 |
| 33-37 | Record constraints, hybrid key establishment, handshake deadlines, post-quantum primitives and independent group/signature agreement | 39 | 390 |
| **Total** | **37 native stages** | **184** | **1,840** |

This qualification exercises both successful protocol operations and expected rejection or policy-enforcement behavior. The native results support the registered confidentiality, authentication, input-validation and session-state contracts at the tested interfaces.

[Complete native test index and individual JSON records](Results/README.md#native-regression-test-index).

### Independent interoperability

OpenSSL 3.5.5 served as the independent TLS peer. Both QSC client and server roles completed authenticated handshakes and application-data exchange for the following negotiated configurations.

| Cipher suite | Key-exchange group | Certificate signature | Passed roles |
|---|---|---|---|
| TLS_AES_128_GCM_SHA256 | secp256r1 | ECDSA P-256/SHA-256 | Client, server |
| TLS_AES_256_GCM_SHA384 | secp384r1 | ECDSA P-384/SHA-384 | Client, server |
| TLS_CHACHA20_POLY1305_SHA256 | X25519 | ECDSA P-256/SHA-256 | Client, server |

Six distinct role/profile combinations passed, including one repeated client baseline, yielding seven successful executions in total. These results establish interoperability for the selected configurations independently of the native QSC peer implementation.

[Client interoperability record](Results/Tests/QSA-12-INTEROP-001.json) · [Server interoperability record](Results/Tests/QSA-12-INTEROP-002.json) · [Execution evidence](Results/README.md#independent-interoperability).

### Memory, arithmetic and concurrency instrumentation

| Instrumentation | Measured workload | Outcome |
|---|---|---|
| AddressSanitizer | Complete native suite in the Clang sanitizer profile | No reported diagnostic |
| UndefinedBehaviorSanitizer | Complete native suite in the Clang sanitizer profile | No reported diagnostic |
| Leak instrumentation | Registered instrumented native execution | No reported diagnostic |
| ThreadSanitizer | Complete native suite in the Clang TSan profile | No reported diagnostic |

The instrumented results support the implementation's observed memory, arithmetic and concurrency behavior under the registered workloads. The TLS-specific supplemental compiler diagnostic count was zero.

[Execution evidence](Results/README.md#execution-register) · [Technical assessment](Analysis/README.md#implementation-qualification).

### Coverage

The GCC coverage profile measured 20 TLS implementation C files.

| Measurement | Executed / total | Coverage |
|---|---:|---:|
| Lines | 7,373 / 9,624 | 76.61% |
| Branches executed | 4,778 / 6,065 | 78.78% |
| Branch outcomes taken | 2,816 / 6,065 | 46.43% |

Branch execution measures whether a registered branch was reached; outcomes taken measure observed branch directions. Counts are reconstructed from gcov's rounded per-file percentages and denominators. The coverage register identifies the measured source scope and supports subsequent path disposition.

[Coverage register](Results/coverage.json) · [Technical assessment](Analysis/README.md#implementation-qualification).

### Source and dependency reconciliation

The source review matched all 355 entries in the production source directory against the qualified baseline at the recorded [publication snapshot](https://github.com/QRCS-CORP/QSC/commit/05ca9fa8ac6eec1c81525eddfb14c794e1694f7c). Separately, the upstream reconciliation matched 223 selected source and header files across 17 dependency groups. The latter links the protocol qualification to the corresponding shared cryptographic and utility evidence under the registered applicability and source-identity conditions.

[Dependency register](Results/dependency-map.json) · [Source and dependency assessment](Analysis/README.md).

## 5. Technical security assessment

The native regression campaign establishes consistent execution of the registered TLS 1.3 contracts across ten profiles. Independent OpenSSL interoperability corroborates the implementation's ability to establish authenticated connections and exchange application data using the three selected cipher suites. Instrumented execution and compiler diagnostics provide complementary engineering evidence; coverage quantifies the exercised implementation, and dependency reconciliation ties the results to the qualified source.

The executed evidence is accepted within its registered scope. Dedicated robustness qualification, standalone bounded verification, formal protocol-model evidence, TLS-specific timing and binary review, complete coverage-path disposition and AVX-512 execution remain separate qualification items. Upstream acceptance conditions are maintained in the dependency register.

[Technical assessment](Analysis/README.md) · [Applicability register](Results/applicability.json) · [Claims register](Results/claims.json).

## 6. Evidence and reproduction

| Resource | Publication content |
|---|---|
| [Execution evidence](Results/README.md) | Native test identifiers, job links, per-profile outcomes and interoperability cases |
| [Technical assessment](Analysis/README.md) | Interpretation, source scope and analytical disposition |
| [Structured results](Results/results.json) | Machine-readable test results |
| [Claims](Results/claims.json) | Evidence-backed claims and scope |
| [Coverage](Results/coverage.json) | Source coverage measurements |
| [Applicability](Results/applicability.json) | Qualification applicability |
| [Dependencies](Results/dependency-map.json) | Source identity and upstream acceptance conditions |
| [Primary evidence](Results/artifacts.json) | Execution and artifact provenance |
| [Component integrity manifest](SHA256SUMS) · [Global manifest](../../SHA256SUMS) | Evidence integrity validation |

Select the stable test identifier in the execution register to locate the corresponding structured result, runner and associated evidence. Use the recorded source and execution revisions when reproducing the qualification.
