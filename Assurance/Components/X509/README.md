# X.509 and certificate infrastructure

An X.509 certificate associates an identity with a public key. Reading its fields, checking a signature and deciding whether to trust it are separate operations.

All 90 original and 80 regression group executions passed. The selected cases exercised certificate processing and the configured trust policy. The result depends on the trust inputs and policy used in the checks. A deployment supplies its own trust anchors.

[Methods, results and conclusion](../../../Assurance-Reports/Components/X509.md) · [Qualification decision](../../qualification-status.json#L1046)

**QSA-11B | Native qualification and bounded contract evidence consolidated**

[Master catalogue](../../README.md) · [Encoding and ASN.1](../Encoding/README.md) · [Results](Results/results.json) · [Test index](Results/README.md) · [Claims](Results/claims.json) · [Applicability](Results/applicability.json) · [Coverage](Results/coverage.json) · [Primary archive register](Results/artifacts.json) · [Technical assessment](Analysis/README.md)

## Qualification summary

X.509 certificate and key infrastructure: Regression, lifecycle and bounded erasure evidence consolidated. Evaluated scope: Certificate, CSR, CRL, validation policy, PKCS #8/#12, classical and selected PQ signature profiles; cleanup and storage lifecycle.

## 1. Technology and implementation

QSC implements certificate and key infrastructure with certificate and request representations, revocation list handling, validation-policy processing, public-key signature integration, DER/PEM formats and key containers. The evaluated work includes classical ECDSA digest behavior, selected post-quantum configurations and SLH-DSA interfaces, together with PKCS #8 key representation and PKCS #12 ownership/cleanup. The standards basis includes RFC 5280, RFC 2986, RFC 7468, RFC 5958 and RFC 7292 as applicable. The conformance evidence applies to the documented QSC profile and evaluated standards requirements.

Relevant source: [X.509 source modules](https://github.com/QRCS-CORP/QSC/tree/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef/Source/QSC), [key handling](https://github.com/QRCS-CORP/QSC/blob/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef/Source/QSC/x509key.c), [key writing](https://github.com/QRCS-CORP/QSC/blob/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef/Source/QSC/x509keywrite.c), [PKCS #12](https://github.com/QRCS-CORP/QSC/blob/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef/Source/QSC/x509pkcs12.c), [memory services](https://github.com/QRCS-CORP/QSC/blob/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef/Source/QSC/memutils.c). The implementation composes ASN.1 and OID handling with selected signature, digest and key-container services. Private storage follows explicit initialization, ownership and disposal boundaries.

## 2. Test methodology and acceptance criteria

The qualification evaluates fixed public/synthetic certificate and key fixtures, representation and signature correspondence, selected trust-policy outcomes and lifecycle postconditions. Trust anchors and intended policy are configured separately from the encoded object. Private-key storage must be initialized, kept within its ownership boundary and explicitly erased at disposal. The tests do not imply qualification of live third-party infrastructure, complete revocation or external trust policy, all parser paths, or TLS composition.

## 3. Execution environment

Evaluated production source: [71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef](https://github.com/QRCS-CORP/QSC/commit/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef). Native qualification [revision](https://github.com/QRCS-CORP/QSC/commit/7e9a6dd849d60a41079c2b4ab81b399c96ed6ab3); regression and cleanup [revision](https://github.com/QRCS-CORP/QSC/commit/293abad498ea27d3560059e21a9f3718e3f6453e); public fixture and CBMC [revision](https://github.com/QRCS-CORP/QSC/commit/3ed8e27b28d09a484c69eb7a58d2472c0c139d30); lifecycle [revision](https://github.com/QRCS-CORP/QSC/commit/a084e46453ddfeaeb524c2a9e24bf767e6a9b9f0). Production code is source-pinned; no production code or ABI changes are part of this publication.

| Campaign | Executed configuration | Retained outcome |
|---|---|---:|
| [Original native](https://github.com/QRCS-CORP/QSC/actions/runs/50131785530) | Linux x64 GCC release P1/P3/P5, Clang release P1; GCC and Clang P1 ASan/UBSan; GCC P1 coverage; MSVC Windows x64 P1; Apple Clang macOS arm64 P1 | 9/9 profiles |
| [Native regression](https://github.com/QRCS-CORP/QSC/actions/runs/50144276912) | Same Linux and Windows configurations; original macOS baseline retained separately | 8 passing retained profiles |
| [Synthetic cleanup](https://github.com/QRCS-CORP/QSC/actions/runs/50144277075) | GCC Linux, MSVC Windows, Apple Clang macOS | 3/3 profiles |
| [Fixed public fixtures and formal contracts](https://github.com/QRCS-CORP/QSC/actions/runs/50154469535) | GCC 13.3.0 Linux x86-64 release, ASan/UBSan and coverage; CBMC 6.8.0 bounded scalar model | 4/4 jobs |
| [Storage lifecycle](https://github.com/QRCS-CORP/QSC/actions/runs/50156756060) | GCC Linux release, ASan/UBSan and coverage; MSVC Windows and Apple Clang macOS release | 5/5 profiles |

Native builds use CMake Release or Debug; sanitizer configurations apply address and undefined-behavior instrumentation with frame pointers; coverage uses GCC `--coverage -O0 -g`. OpenSSL 3.0.13 correspondence is enabled in the seven original and seven rerun Linux profiles, not in the native Windows or Apple profiles. The P1/P3/P5 selectors identify the security-class configurations evaluated in the recorded matrix. Exact configure arguments, OS, architecture, OpenSSL version where requested, and binary digests are recorded in each native receipt. Compiler patch versions are not universally available in the native receipts.

Execution specifications: [native workflow](https://github.com/QRCS-CORP/QSC/blob/7e9a6dd849d60a41079c2b4ab81b399c96ed6ab3/.github/workflows/assurance-qsa11-native.yml); [cleanup workflow](https://github.com/QRCS-CORP/QSC/blob/293abad498ea27d3560059e21a9f3718e3f6453e/.github/workflows/assurance-qsa11-cleanup.yml); [additional workflow](https://github.com/QRCS-CORP/QSC/blob/3ed8e27b28d09a484c69eb7a58d2472c0c139d30/.github/workflows/assurance-qsa11-additional.yml); [lifecycle workflow](https://github.com/QRCS-CORP/QSC/blob/a084e46453ddfeaeb524c2a9e24bf767e6a9b9f0/.github/workflows/assurance-qsa11-lifecycle.yml). All input fixtures are fixed or synthetic. Negative or bounded-model control outcomes are distinguished from failed qualification targets.

Primary execution sources: [native X.509 runner](https://github.com/QRCS-CORP/QSC/blob/7e9a6dd849d60a41079c2b4ab81b399c96ed6ab3/Assurance/Components/X509/Runners/qsa11_x509.c), [shared CMake configuration](https://github.com/QRCS-CORP/QSC/blob/7e9a6dd849d60a41079c2b4ab81b399c96ed6ab3/Assurance/Components/Encoding/Runners/CMakeLists.txt), [native driver](https://github.com/QRCS-CORP/QSC/blob/7e9a6dd849d60a41079c2b4ab81b399c96ed6ab3/Assurance/Components/Encoding/Runners/qualify.py), [cleanup runner](https://github.com/QRCS-CORP/QSC/blob/293abad498ea27d3560059e21a9f3718e3f6453e/Assurance/Components/X509/Runners/SecretHandling/qsa11_cleanup.c), and the pinned additional/lifecycle workflows above.

## 4. Results by discipline

| Stable test identifier | Method and settings | Recorded outcome |
|---|---|---|
| [QSA-11-CBMC-CONTROL-001](Results/Tests/QSA-11-CBMC-CONTROL-001.json) | Expected counterexample verifies detection of an intentionally false control assertion. | 5,058/5,059 successful properties; control qualified |
| [QSA-11-CBMC-CONTROL-002](Results/Tests/QSA-11-CBMC-CONTROL-002.json) | Expected verification qualifies the bounded solver configuration. | 5,059/5,059 successful properties; control qualified |
| [QSA-11B-CBMC-001](Results/Tests/QSA-11B-CBMC-001.json) | Production-bound allocated 8-byte storage-erasure contract; CBMC unwind 12. | 5,059/5,059 successful properties; verified |
| [QSA-11B-CLEANUP-001](Results/Tests/QSA-11B-CLEANUP-001.json) | Initialized synthetic PKCS #12 bundle cleanup postcondition. | 3/3 cleanup profiles passed |
| [QSA-11B-CORE-001](Results/Tests/QSA-11B-CORE-001.json) | Core certificate regression and format handling. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-CRL-001](Results/Tests/QSA-11B-CRL-001.json) | Certificate revocation list regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-CSR-001](Results/Tests/QSA-11B-CSR-001.json) | Certificate signing request regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-DER-LIFECYCLE-001](Results/Tests/QSA-11B-DER-LIFECYCLE-001.json) | Synthetic key-format DER round trip. | 5/5 lifecycle profiles passed |
| [QSA-11B-ECDSA-001](Results/Tests/QSA-11B-ECDSA-001.json) | Selected ECDSA digest handling regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-ENCODING-001](Results/Tests/QSA-11B-ENCODING-001.json) | Selected certificate and key-format integration regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-ERASE-001](Results/Tests/QSA-11B-ERASE-001.json) | Fixed synthetic storage erasure postcondition. | 3/3 cleanup profiles passed |
| [QSA-11B-INITIALIZE-001](Results/Tests/QSA-11B-INITIALIZE-001.json) | Fixed synthetic key-storage initialization postcondition. | 3/3 fixed profiles passed |
| [QSA-11B-INTEROP-001](Results/Tests/QSA-11B-INTEROP-001.json) | Fixed positive interoperability regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-MODEL-001](Results/Tests/QSA-11B-MODEL-001.json) | Abstract initialized/owned/cleared finite-domain transitions; no production-C binding. | 4,374 transitions passed (abstract) |
| [QSA-11B-OWNERSHIP-001](Results/Tests/QSA-11B-OWNERSHIP-001.json) | Owned synthetic bundle cleanup. | 5/5 lifecycle profiles passed |
| [QSA-11B-PEM-001](Results/Tests/QSA-11B-PEM-001.json) | Certificate PEM representation regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-PEM-LIFECYCLE-001](Results/Tests/QSA-11B-PEM-LIFECYCLE-001.json) | Synthetic key-format PEM round trip. | 5/5 lifecycle profiles passed |
| [QSA-11B-POLICY-001](Results/Tests/QSA-11B-POLICY-001.json) | Selected certificate validation policy regression on synthetic fixtures. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-PQC-001](Results/Tests/QSA-11B-PQC-001.json) | Selected P1/P3/P5 configurations, where recorded. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-SECURE-STORAGE-001](Results/Tests/QSA-11B-SECURE-STORAGE-001.json) | Synthetic allocation, erasure and release lifecycle. | 5/5 lifecycle profiles passed |
| [QSA-11B-SLH-DSA-001](Results/Tests/QSA-11B-SLH-DSA-001.json) | Selected SLH-DSA certificate interface regression. | 9/9 native; 8/8 regression profiles passed |

The original joint native matrix accounts for 90 X.509 group executions; the retained rerun adds 80. The cleanup matrix contains six group observations (two per profile). Three fixed public-fixture builds exercised the private-key initialization group, and five lifecycle builds exercised the four X.509 groups (20 X.509 observations) and companion DER group (five Encoding observations). All retained observations in these groups passed. The original macOS native baseline passed; the later native regression macOS result was cancelled/unavailable and is not credited. Subsequent macOS cleanup and lifecycle artifacts both passed.

### Coverage and instrumentation

The original joint GCC coverage record measured **7,617/14,960 lines (50.92%)** and **4,743/13,483 branches (35.18%)** across 28 source files. The regression coverage receipt records the same aggregate; supplemental fixed-fixture and lifecycle gcov measurements have selected-file denominators and are retained separately. They cannot be summed into a union or treated as separate complete component coverage. Residual API, path, variant and error-path disposition remains open.

See the [coverage register](Results/coverage.json) for the original and rerun receipts and the separate fixed-fixture and lifecycle gcov reports. Selected lifecycle source-file coverage includes encoding, ASN.1, key writing, memory, key handling and PKCS #12; the measured percentages describe that workload, not the aggregate implementation.

### Machine code and formal evidence

The source-bound CBMC campaign uses CBMC 6.8.0, scalar Linux x86-64 C11, unwind 12 with unwinding assertions, bounds, pointer, pointer-overflow, signed-overflow, undefined-shift and division-by-zero checks. Both selected targets resolved **5,059/5,059** tool properties successfully (10,118 target property-check outcomes); the two controls qualified separately, including the expected counterexample for the deliberately false control. This is bounded verification of selected production-C contracts, not a complete source or parser proof. The abstract finite-domain models are recorded separately from production-C verification.

The X.509 production-bound target verifies the selected 8-byte allocated storage-erasure contract. Its 5,059 successful property checks are limited to the bounded harness. The 4,374-transition abstract lifecycle model is not a production-bound proof. The selected optimized GCC x86-64 release inspection records explicit erasure stores and erase-before-release behavior of the selected storage/cleanup routines. The original binaries are identified by retained SHA-256 receipts; these observations are not complete optimized secret-path or timing verification.

[Formal harness/configuration](https://github.com/QRCS-CORP/QSC/blob/3ed8e27b28d09a484c69eb7a58d2472c0c139d30/Assurance/Components/X509/Formal/qsa11-cbmc.json) · [Technical assessment](Analysis/README.md) · [Formal results](Results/Receipts/qsa11-cbmc-50154469535-1/results.json) · [Primary evidence](Results/artifacts.json)

## 5. Technical assessment

The retained evidence supports the exercised native certificate/key-format, request, revocation-list, selected validation-policy and signature-integration behavior, augmented by synthetic ownership and storage lifecycle tests on Linux, Windows and macOS. The bounded erasure contract and selected optimized binary inspection provide complementary evidence for the explicit disposal boundary. Successful qualification groups support a positive scoped implementation assessment, not a claim that every certificate policy, parser, key profile or deployment has been qualified.

Full acceptance remains conditional on API-level coverage disposition, coverage-guided parser fuzzing, broader static and semantic analysis, comprehensive secret-flow verification and review of the matched codec, digest, signature and memory-service dependencies. TLS 1.3 is the separate QSA-12 programme. See [dependency register](Results/dependency-map.json), [claim register](Results/claims.json) and [applicability](Results/applicability.json).

## 6. Evidence and reproduction

The shared QSA-11A/B register retains 29 original hosted primary archives with matching recorded GitHub SHA-256 digests, 37 verified embedded manifest entries, and the local abstract-model receipt. Original packaging manifests covering 104 entries were reconciled before consolidation. The final macOS lifecycle artifact was recovered and verified independently after the interim package. Original, rerun and supplemental records remain distinct; archive digests verify data integrity rather than independently certifying the implementation.

| Resource | Content |
| --- | --- |
| [Execution evidence](Results/README.md) | Stable test records and runner provenance |
| [Technical assessment](Analysis/README.md) | Assessment and acceptance disposition |
| [Structured results](Results/results.json) | Machine-readable outcomes |
| [Claims](Results/claims.json) | Evidence-backed claims |
| [Coverage](Results/coverage.json) | Measured coverage scope |
| [Applicability](Results/applicability.json) | Qualified scope and conditions |
| [Primary evidence](Results/artifacts.json) | Original artifacts and provenance |
| [Dependencies](Results/dependency-map.json) | Dependency conditions and identity |
| [Component manifest](SHA256SUMS) | Component integrity |
| [Global manifest](../../SHA256SUMS) | Assurance integrity |
