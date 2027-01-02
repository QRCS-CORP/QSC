# Encoding, ASN.1 and object identifiers

Encoding routines translate between stored or transmitted bytes and application values. The checks compared both the exact output bytes and the values a reader recovered.

All 70 original and 63 regression group executions passed. The two sets retain their own revisions. Successful decoding alone gives no authority to the contents. Certificate validation and application policy have their own evidence.

[Methods, results and conclusion](../../../Assurance-Reports/Components/Encoding.md) · [Qualification decision](../../qualification-status.json#L1019)

**QSA-11A | Native qualification and bounded contract evidence consolidated**

[Master catalogue](../../README.md) · [X.509 certificate infrastructure](../X509/README.md) · [Results](Results/results.json) · [Test index](Results/README.md) · [Claims](Results/claims.json) · [Applicability](Results/applicability.json) · [Shared coverage](../X509/Results/coverage.json) · [Shared primary archive register](../X509/Results/artifacts.json)

## Qualification summary

Encoding, ASN.1 and object identifiers: Native, independent reference and bounded contract evidence consolidated. Evaluated scope: Base64, hexadecimal, BER/DER, PEM, OID and selected capacity/fixture contracts.

## 1. Technology and implementation

QSC supplies reusable binary/text encodings and ASN.1 parsing and serialization services for certificate, key and protocol containers. The evaluated scope includes Base64, hexadecimal, PEM, supported BER/DER representations and the OID registry. DER prescribes canonical encodings of ASN.1 values; BER support is not equivalent to universal DER acceptance. Encoding and object identification provide representation, not confidentiality or authentication. The implementation is evaluated for correspondence, capacity discipline, canonical representation and ownership at its recorded API boundaries.

Relevant source at the evaluated revision: [encoding.c](https://github.com/QRCS-CORP/QSC/blob/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef/Source/QSC/encoding.c), [asn1.c](https://github.com/QRCS-CORP/QSC/blob/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef/Source/QSC/asn1.c), [OID module family](https://github.com/QRCS-CORP/QSC/tree/71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef/Source/QSC). X.509 consumes these contracts; memory and integer service behavior is a separate dependency. Standards basis: ITU-T X.690, RFC 4648 and RFC 7468; the execution record is not an assertion of comprehensive conformance to every provision.

## 2. Test methodology and acceptance criteria

Public input representations must decode consistently according to the applicable encoding policy and preserve output boundaries. Private-key encoding and storage are evaluated only through the specific synthetic lifecycle and cleanup contracts recorded in the companion X.509 campaign. Ordinary public parsing does not warrant an unconditional constant-time claim. Independent references provide corroboration for matched policies; instrumented execution observes runtime memory and arithmetic checks on the exercised paths.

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

The original native runner is [qsa11_encoding.c](https://github.com/QRCS-CORP/QSC/blob/7e9a6dd849d60a41079c2b4ab81b399c96ed6ab3/Assurance/Components/Encoding/Runners/qsa11_encoding.c); the [CMake configuration](https://github.com/QRCS-CORP/QSC/blob/7e9a6dd849d60a41079c2b4ab81b399c96ed6ab3/Assurance/Components/Encoding/Runners/CMakeLists.txt) and [qualification driver](https://github.com/QRCS-CORP/QSC/blob/7e9a6dd849d60a41079c2b4ab81b399c96ed6ab3/Assurance/Components/Encoding/Runners/qualify.py) identify the executed build and group reporting. The [regression runner](https://github.com/QRCS-CORP/QSC/blob/293abad498ea27d3560059e21a9f3718e3f6453e/Assurance/Components/Encoding/Runners/qsa11_encoding.c) is pinned separately.

## 4. Results by discipline

| Stable test identifier | Method and settings | Recorded outcome |
|---|---|---|
| [QSA-11A-BASE64-001](Results/Tests/QSA-11A-BASE64-001.json) | Fixed encoding/decoding regression; checked valid representation and round-trip correspondence. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-BER-001](Results/Tests/QSA-11A-BER-001.json) | Basic Encoding Rules regression for supported ASN.1 representation. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-CBMC-001](Results/Tests/QSA-11A-CBMC-001.json) | Production-bound Base64 size contract for public lengths 0–64; CBMC unwind 12. | 5,059/5,059 successful properties; verified |
| [QSA-11A-DER-001](Results/Tests/QSA-11A-DER-001.json) | Distinguished Encoding Rules regression and canonical representation checks. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-DER-FIXTURE-001](Results/Tests/QSA-11A-DER-FIXTURE-001.json) | Fixed valid synthetic DER decode. | 5/5 lifecycle profiles passed |
| [QSA-11A-HEX-001](Results/Tests/QSA-11A-HEX-001.json) | Fixed hexadecimal codec regression and byte correspondence. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-MODEL-001](Results/Tests/QSA-11A-MODEL-001.json) | Abstract finite-domain capacity relation; not bound to production C. | 18,513 cases passed (abstract) |
| [QSA-11A-OID-001](Results/Tests/QSA-11A-OID-001.json) | Registry mapping regression across 73 recorded entries. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-OPENSSL-001](Results/Tests/QSA-11A-OPENSSL-001.json) | Independent OpenSSL-enabled codec correspondence; not executed on Windows or macOS native baseline. | 7/7 native; 7/7 regression profiles passed |
| [QSA-11A-PEM-001](Results/Tests/QSA-11A-PEM-001.json) | PEM text encoding and decoding regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-PUBLIC-BASE64-001](Results/Tests/QSA-11A-PUBLIC-BASE64-001.json) | 64 fixed valid public byte-sequence round trips per GCC build. | 3/3 fixed profiles passed |
| [QSA-11A-PUBLIC-HEX-001](Results/Tests/QSA-11A-PUBLIC-HEX-001.json) | 64 fixed valid public byte-sequence round trips per GCC build. | 3/3 fixed profiles passed |
| [QSA-11A-REFERENCE-001](Results/Tests/QSA-11A-REFERENCE-001.json) | Reference regression on fixed representations. | 9/9 native; 8/8 regression profiles passed |

The original matrix recorded 70 Encoding group executions (including seven OpenSSL-enabled correspondences), and the retained rerun recorded 63. Supplemental valid public fixture and lifecycle groups add separate observations. The 64 Base64 and 64 hex fixtures per fixed-fixture build represent 384 codec round-trip fixture executions across three GCC builds, not 384 distinct inputs. Results are reported without merging unlike counting units.

### Coverage and instrumentation

The original joint GCC coverage record measured **7,617/14,960 lines (50.92%)** and **4,743/13,483 branches (35.18%)** across 28 source files. The regression coverage receipt records the same aggregate; supplemental fixed-fixture and lifecycle gcov measurements have selected-file denominators and are retained separately. They cannot be summed into a union or treated as separate complete component coverage. Residual API, path, variant and error-path disposition remains open.

The source-bound CBMC campaign uses CBMC 6.8.0, scalar Linux x86-64 C11, unwind 12 with unwinding assertions, bounds, pointer, pointer-overflow, signed-overflow, undefined-shift and division-by-zero checks. Both selected targets resolved **5,059/5,059** tool properties successfully (10,118 target property-check outcomes); the two controls qualified separately, including the expected counterexample for the deliberately false control. This is bounded verification of selected production-C contracts, not a complete source or parser proof. The abstract finite-domain models are recorded separately from production-C verification.

The Encoding target verifies the selected Base64 sizing relation over public lengths 0–64, with 5,059 successful tool properties. The independent abstract capacity model checks 18,513 finite-domain cases but is not an implementation proof. See the [formal configuration](https://github.com/QRCS-CORP/QSC/blob/3ed8e27b28d09a484c69eb7a58d2472c0c139d30/Assurance/Components/X509/Formal/qsa11-cbmc.json), [shared results](../X509/Results/results.json) and [archive register](../X509/Results/artifacts.json).

## 5. Technical assessment

The evidence establishes positive fixed-input codec correspondence across the exercised native toolchains, the selected independent OpenSSL comparison, and the bounded production-C capacity contract. Instrumentation and coverage results support the scoped implementation qualification. They do not establish complete ASN.1 canonicality, all tag and length combinations, all supported representation profiles, or comprehensive memory safety.

The remaining qualification gates are exported API/format inventory and coverage disposition, comprehensive parser fuzzing, static and broader bounded analysis, secret-handling assessment where applicable, and conditional acceptance of integer and memory foundations. The joint X.509 programme inherits no stronger claim than the recorded matching codec contract. [Dependencies](Results/dependency-map.json).

The retained original primary artifacts and directly browsable receipts are indexed in the [companion X.509 results directory](../X509/Results/README.md). Component and root manifests establish byte integrity; they are not independent certification.

## 6. Evidence and reproduction

| Resource | Content |
| --- | --- |
| [Execution evidence](Results/README.md) | Stable test records and runner provenance |
| [Structured results](Results/results.json) | Machine-readable outcomes |
| [Claims](Results/claims.json) | Evidence-backed claims |
| [Applicability](Results/applicability.json) | Qualified scope and conditions |
| [Dependencies](Results/dependency-map.json) | Dependency conditions and identity |
| [Component manifest](SHA256SUMS) | Component integrity |
| [Global manifest](../../SHA256SUMS) | Assurance integrity |
