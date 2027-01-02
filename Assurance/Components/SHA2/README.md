# SHA-2 secure hash family | QSA-02

SHA-2 computes a fixed-length digest. The tests examined lengths at which padding or an extra input block changes the work needed to finish the message.

The three digest variants matched independent values at 28 message lengths. The wider family completed 39 shared jobs. The 39 jobs also contain HMAC, HKDF and PBMAC1 work. Each component report identifies the part relevant to its own interface.

[Methods, results and conclusion](../../../Assurance-Reports/Components/SHA2.md) · [Qualification decision](../../qualification-status.json#L353)

**Status: implementation qualification complete; functional, instrumented and selected analytical evidence consolidated.**

[Assurance catalogue](../../README.md) · [HMAC](../HMAC/README.md) · [HKDF](../HKDF/README.md) · [PBMAC1](../PBMAC1/README.md) · [Primary evidence](Results/README.md) · [Analytical review](Analysis/README.md)

## Qualification summary

SHA-2 secure hash family: 39/39 shared QSA-02 jobs successful; scoped evidence integrated. Evaluated scope: SHA-256, SHA-384, SHA-512.

| Shared QSA-02 campaign measure | Result |
| --- | --- |
| Intended jobs completed | 39/39 |
| Native profiles | 17 |
| Release and sanitizer builds | 34 |
| Release/sanitizer named groups | 442 |
| Coverage named groups | 104 |
| GCC analyzer profiles / warnings | 8 / 0 |
| Retained archives | 39 |

These counts are shared across the four component pages, not additive.

## 1. Technology and implementation

SHA-2 provides fixed-length digests supporting keyed constructions elsewhere in QSC.

SHA-256, SHA-384, SHA-512.

FIPS 180-4 specifies the digest algorithms. The compression functions use fixed-width modular additions, rotations, logical functions and fixed round schedules. Digest sizes are 256, 384 and 512 bits. Collision resistance and preimage resistance are distinct security properties; neither is proved by implementation tests.

[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) · [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) · [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) · [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) · [RFC 9879](https://www.rfc-editor.org/rfc/rfc9879)

## 2. Test methodology and acceptance criteria

Independent Python references over 28 message lengths, published compression fixtures, incremental/one-shot processing, disposal and selected relational compression verification.

The functional cases compare reference outcomes; engineering and verification results retain their recorded model and configuration scope.

## 3. Execution environment

The shared 17-profile native matrix spans GCC and Clang scalar and accelerated x86-64/ARM64 configurations and MSVC Windows scalar. Exact binary identities are indexed in the shared results; timing and formal targets use separately registered configurations.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · [Qualification revision](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) · [Original workflow](https://github.com/QRCS-CORP/QSC/blob/2c9b2675cf4bda95942c7d296d8a065b7629ae8c/.github/workflows/assurance-sha2.yml) · [Campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140).

## 4. Results by discipline

All three digest variants agree with independent Python references over 28 message lengths, including empty input, padding and block boundaries, and the published abc compression fixtures. Streaming and one-shot equivalence and disposal were exercised in all 17 profiles. Selected GCC scalar SHA-256 and SHA-512 compression paths completed relational binary verification.

### Individual registered results

| Test ID | Discipline | Indexed observations |
|---|---|---|
| [QSA-SHA2-BINARY-001](Results/Tests/QSA-SHA2-BINARY-001.json) | binary | 17 |
| [QSA-SHA2-BINSEC-256](Results/Tests/QSA-SHA2-BINSEC-256.json) | binsec | 1 |
| [QSA-SHA2-BINSEC-512](Results/Tests/QSA-SHA2-BINSEC-512.json) | binsec | 1 |
| [QSA-SHA2-BINSEC-CONTROL-001](Results/Tests/QSA-SHA2-BINSEC-CONTROL-001.json) | binsec | 3 |
| [QSA-SHA2-BINSEC-CONTROL-002](Results/Tests/QSA-SHA2-BINSEC-CONTROL-002.json) | binsec | 3 |
| [QSA-SHA2-CBMC-CONTROL-001](Results/Tests/QSA-SHA2-CBMC-CONTROL-001.json) | cbmc | 5 |
| [QSA-SHA2-CBMC-CONTROL-002](Results/Tests/QSA-SHA2-CBMC-CONTROL-002.json) | cbmc | 5 |
| [QSA-SHA2-COV-001](Results/Tests/QSA-SHA2-COV-001.json) | coverage | 16 |
| [QSA-SHA2-CT-0](Results/Tests/QSA-SHA2-CT-0.json) | timing | 4 |
| [QSA-SHA2-CT-1](Results/Tests/QSA-SHA2-CT-1.json) | timing | 4 |
| [QSA-SHA2-FUNC-256](Results/Tests/QSA-SHA2-FUNC-256.json) | functional | 42 |
| [QSA-SHA2-FUNC-384](Results/Tests/QSA-SHA2-FUNC-384.json) | functional | 42 |
| [QSA-SHA2-FUNC-512](Results/Tests/QSA-SHA2-FUNC-512.json) | functional | 42 |
| [QSA-SHA2-KAT-001](Results/Tests/QSA-SHA2-KAT-001.json) | functional | 42 |
| [QSA-SHA2-PERF-DIGEST-256](Results/Tests/QSA-SHA2-PERF-DIGEST-256.json) | performance | 8 |
| [QSA-SHA2-PERF-DIGEST-384](Results/Tests/QSA-SHA2-PERF-DIGEST-384.json) | performance | 8 |
| [QSA-SHA2-PERF-DIGEST-512](Results/Tests/QSA-SHA2-PERF-DIGEST-512.json) | performance | 8 |
| [QSA-SHA2-PREFLIGHT-001](Results/Tests/QSA-SHA2-PREFLIGHT-001.json) | preflight | 1 |
| [QSA-SHA2-STATIC-001](Results/Tests/QSA-SHA2-STATIC-001.json) | static | 16 |

Indexed observations include repeated profile executions. The shared analytical review records source coverage, compiler diagnostics and retained binary inspection by profile.

### Shared engineering evidence

Selected SHA-256 and SHA-512 scalar compression relational targets verified.

| Family discipline | Shared result |
| --- | --- |
| Statistical timing | 16 target executions; 16,796,304 observations; maximum absolute t 3.4528659038042826 |
| Bounded verification | 5 targets; 33,636 successful properties |
| Relational verification | 3 targets |
| Binary reconciliation | 17 retained identities; 268,961 instruction rows |
| Compiler diagnostics | 8 GCC profiles; 0 warnings |

These are QSA-02 family-level figures. The [shared analytical review](Analysis/README.md) identifies specific compiled profile coverage including SHA-2 and PBMAC1; it does not present the shared figures as component-specific totals.

## 5. Technical assessment

The results support a positive assessment of the evaluated implementation against its standardized construction and API contracts. The shared release and sanitizer matrix spans GCC and Clang scalar, SHA-NI, AVX2/BMI2, AVX2/SHA-NI, AVX-512, ARM64 scalar and ARM SHA extensions, and MSVC Windows scalar. Timing and formal models are narrower scalar targets. Timing measurements and bounded-model properties apply to their registered scalar targets and public conditions. See the [analytical review](Analysis/README.md) for explicit coverage and dependency dispositions.

The [applicability register](Results/applicability.json) identifies evaluated and remaining disciplines. The dependency register identifies the applicable upstream properties and matching configurations. Historical NIST ACVTS Demo results remain tied to their recorded source and configuration. Separate X.509 encoded-profile qualification is not implied by the PBMAC1 API tests.

## 6. Evidence and reproduction

The family campaign completed 39/39 intended jobs successfully. All 39 original primary evidence archives are retained with matching GitHub digests and 922 independently verified internal manifest entries. The 17 implementation profiles completed 34 release/instrumented builds and 442 named group executions, plus 104 coverage group executions. See the [shared results](Results/results.json), [coverage](Results/coverage.json), [timing](Results/timing.json), [formal verification](Results/formal.json), [performance](Results/performance.json), and [claims](Results/claims.json). Family totals are shared and must not be summed over these four pages.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · [Qualification revision](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) · [Original workflow](https://github.com/QRCS-CORP/QSC/blob/2c9b2675cf4bda95942c7d296d8a065b7629ae8c/.github/workflows/assurance-sha2.yml) · [Campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140).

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
