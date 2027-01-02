# HKDF extract-and-expand key derivation | QSA-02

HKDF derives key material in two stages. Checking the intermediate key separately from the final bytes helps identify where a disagreement begins.

The three SHA-2 variants matched independent calculations for extraction and expansion, including the cases with empty salt and empty context information. These comparisons share the SHA-2 campaign. An application still selects the inputs, purpose and length of each derived key.

[Methods, results and conclusion](../../../Assurance-Reports/Components/HKDF.md) · [Qualification decision](../../qualification-status.json#L416)

**Status: implementation qualification complete; functional, instrumented and selected analytical evidence consolidated.**

[Shared SHA-2 family qualification](../SHA2/README.md) · [Assurance catalogue](../../README.md) · [SHA2](../SHA2/README.md) · [HMAC](../HMAC/README.md) · [PBMAC1](../PBMAC1/README.md) · [Primary evidence](../SHA2/Results/README.md) · [Analytical review](../SHA2/Analysis/README.md)

## Qualification summary

HKDF extract-and-expand key derivation: 39/39 shared QSA-02 jobs successful; scoped evidence integrated. Evaluated scope: HKDF-SHA-256, HKDF-SHA-384, HKDF-SHA-512.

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

HKDF derives keying material using HMAC extraction and bounded expansion.

HKDF-SHA-256, HKDF-SHA-384, HKDF-SHA-512.

RFC 5869 specifies extraction by HMAC and counter-based expansion. The maximum output is 255 digest blocks (8,160, 12,240 and 16,320 bytes, respectively). HKDF derives keying material; it is not a password-hardening function.

[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) · [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) · [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) · [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) · [RFC 9879](https://www.rfc-editor.org/rfc/rfc9879)

## 2. Test methodology and acceptance criteria

RFC 5869 case 1, independent extract/expand references, empty salt/info and output boundaries, selected timing and bounded rejection checks.

The functional cases compare reference outcomes; engineering and verification results retain their recorded model and configuration scope.

## 3. Execution environment

The shared 17-profile native matrix spans GCC and Clang scalar and accelerated x86-64/ARM64 configurations and MSVC Windows scalar. Exact binary identities are indexed in the shared results; timing and formal targets use separately registered configurations.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · [Qualification revision](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) · [Original workflow](https://github.com/QRCS-CORP/QSC/blob/2c9b2675cf4bda95942c7d296d8a065b7629ae8c/.github/workflows/assurance-sha2.yml) · [Campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140).

## 4. Results by discipline

All three variants agree with independent extract and expand references, including empty salt/info, output length zero and the maximum output. RFC 5869 case 1 was exercised. Six scalar expand timing executions detected no timing difference, and CBMC verified the selected oversized-expand and undersized-extract rejection contracts.

### Individual registered results

| Test ID | Discipline | Indexed observations |
|---|---|---|
| [QSA-HKDF-CBMC-001](../SHA2/Results/Tests/QSA-HKDF-CBMC-001.json) | cbmc | 1 |
| [QSA-HKDF-FUNC-256](../SHA2/Results/Tests/QSA-HKDF-FUNC-256.json) | functional | 42 |
| [QSA-HKDF-FUNC-384](../SHA2/Results/Tests/QSA-HKDF-FUNC-384.json) | functional | 42 |
| [QSA-HKDF-FUNC-512](../SHA2/Results/Tests/QSA-HKDF-FUNC-512.json) | functional | 42 |
| [QSA-SHA2-CT-5](../SHA2/Results/Tests/QSA-SHA2-CT-5.json) | timing | 2 |
| [QSA-SHA2-CT-6](../SHA2/Results/Tests/QSA-SHA2-CT-6.json) | timing | 2 |
| [QSA-SHA2-CT-7](../SHA2/Results/Tests/QSA-SHA2-CT-7.json) | timing | 2 |
| [QSA-SHA2-PERF-HKDF-256](../SHA2/Results/Tests/QSA-SHA2-PERF-HKDF-256.json) | performance | 8 |
| [QSA-SHA2-PERF-HKDF-384](../SHA2/Results/Tests/QSA-SHA2-PERF-HKDF-384.json) | performance | 8 |
| [QSA-SHA2-PERF-HKDF-512](../SHA2/Results/Tests/QSA-SHA2-PERF-HKDF-512.json) | performance | 8 |

Indexed observations include repeated profile executions. The shared analytical review records source coverage, compiler diagnostics and retained binary inspection by profile.

### Shared engineering evidence

Six selected scalar expand timing executions; selected bounded length contracts verified.

| Family discipline | Shared result |
| --- | --- |
| Statistical timing | 16 target executions; 16,796,304 observations; maximum absolute t 3.4528659038042826 |
| Bounded verification | 5 targets; 33,636 successful properties |
| Relational verification | 3 targets |
| Binary reconciliation | 17 retained identities; 268,961 instruction rows |
| Compiler diagnostics | 8 GCC profiles; 0 warnings |

These are QSA-02 family-level figures. The [shared analytical review](../SHA2/Analysis/README.md) identifies specific compiled profile coverage including SHA-2 and PBMAC1; it does not present the shared figures as component-specific totals.

## 5. Technical assessment

The results support a positive assessment of the evaluated implementation against its standardized construction and API contracts. The shared release and sanitizer matrix spans GCC and Clang scalar, SHA-NI, AVX2/BMI2, AVX2/SHA-NI, AVX-512, ARM64 scalar and ARM SHA extensions, and MSVC Windows scalar. Timing and formal models are narrower scalar targets. Timing measurements and bounded-model properties apply to their registered scalar targets and public conditions. See the [analytical review](../SHA2/Analysis/README.md) for explicit coverage and dependency dispositions.

The [applicability register](../SHA2/Results/applicability.json) identifies evaluated and remaining disciplines. The dependency register identifies the applicable upstream properties and matching configurations. Historical NIST ACVTS Demo results remain tied to their recorded source and configuration. Separate X.509 encoded-profile qualification is not implied by the PBMAC1 API tests.

## 6. Evidence and reproduction

The family campaign completed 39/39 intended jobs successfully. All 39 original primary evidence archives are retained with matching GitHub digests and 922 independently verified internal manifest entries. The 17 implementation profiles completed 34 release/instrumented builds and 442 named group executions, plus 104 coverage group executions. See the [shared results](../SHA2/Results/results.json), [coverage](../SHA2/Results/coverage.json), [timing](../SHA2/Results/timing.json), [formal verification](../SHA2/Results/formal.json), [performance](../SHA2/Results/performance.json), and [claims](../SHA2/Results/claims.json). Family totals are shared and must not be summed over these four pages.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · [Qualification revision](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) · [Original workflow](https://github.com/QRCS-CORP/QSC/blob/2c9b2675cf4bda95942c7d296d8a065b7629ae8c/.github/workflows/assurance-sha2.yml) · [Campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140).

| Resource | Content |
| --- | --- |
| [Execution evidence](../SHA2/Results/README.md) | Stable test records and runner provenance |
| [Technical assessment](../SHA2/Analysis/README.md) | Assessment and acceptance disposition |
| [Structured results](../SHA2/Results/results.json) | Machine-readable outcomes |
| [Claims](../SHA2/Results/claims.json) | Evidence-backed claims |
| [Coverage](../SHA2/Results/coverage.json) | Measured coverage scope |
| [Applicability](../SHA2/Results/applicability.json) | Qualified scope and conditions |
| [Primary evidence](../SHA2/Results/artifacts.json) | Original artifacts and provenance |
| [Dependencies](../SHA2/Results/dependency-map.json) | Dependency conditions and identity |
| [Global manifest](../../SHA256SUMS) | Assurance integrity |
