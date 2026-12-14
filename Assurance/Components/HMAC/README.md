# HMAC keyed message authentication | QSA-02

**Status: implementation qualification complete; scoped evidence consolidated; full transitive acceptance held.**

[Shared SHA-2 family qualification](../SHA2/README.md) · [Assurance catalogue](../../README.md) · [SHA2](../SHA2/README.md) · [HKDF](../HKDF/README.md) · [PBMAC1](../PBMAC1/README.md) · [Primary evidence](../SHA2/Results/README.md) · [Analytical review](../SHA2/Analysis/README.md)

## Technology and standards basis

HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512.

RFC 2104 defines the inner and outer keyed hash construction, and RFC 4231 supplies SHA-2 known-answer vectors. Keys longer than the digest block size are hashed before pad construction. Authentication strength depends on the selected hash, secret key entropy and tag policy.

[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) · [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) · [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) · [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) · [RFC 9879](https://www.rfc-editor.org/rfc/rfc9879)

## Final technical security assessment

All variants agree with independent reference MACs across eight key lengths and 28 message lengths and the RFC 4231 case 1 vectors. Incremental processing, explicit disposal and finalization erasure were exercised. Six scalar keyed timing target executions detected no timing difference at the stated threshold. Three bounded HMAC disposal targets and a selected scalar HMAC-SHA-256 relational target completed verification.

The results support a positive assessment of the evaluated implementation against its standardized construction and API contracts. The shared release and sanitizer matrix spans GCC and Clang scalar, SHA-NI, AVX2/BMI2, AVX2/SHA-NI, AVX-512, ARM64 scalar and ARM SHA extensions, and MSVC Windows scalar. Timing and formal models are narrower scalar targets. No timing nondetection or bounded model result is presented as a universal constant-time or correctness proof. See the [analytical review](../SHA2/Analysis/README.md) for explicit coverage and dependency dispositions.

## Qualification results and reproduction

The family campaign completed 39/39 intended jobs after a targeted infrastructure retry. All 39 original primary evidence archives are retained with matching GitHub digests and 922 independently verified internal manifest entries. The 17 implementation profiles completed 34 release/instrumented builds and 442 named group executions, plus 104 coverage group executions. See the [shared results](../SHA2/Results/results.json), [coverage](../SHA2/Results/coverage.json), [timing](../SHA2/Results/timing.json), [formal verification](../SHA2/Results/formal.json), [performance](../SHA2/Results/performance.json), and [claims](../SHA2/Results/claims.json). Family totals are shared and must not be summed over these four pages.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · [Qualification revision](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) · [Original workflow](https://github.com/QRCS-CORP/QSC/blob/2c9b2675cf4bda95942c7d296d8a065b7629ae8c/.github/workflows/assurance-sha2.yml) · [Campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140).

## Individual evidence records

- [QSA-HMAC-BINSEC-256](../SHA2/Results/Tests/QSA-HMAC-BINSEC-256.json)
- [QSA-HMAC-CBMC-256](../SHA2/Results/Tests/QSA-HMAC-CBMC-256.json)
- [QSA-HMAC-CBMC-384](../SHA2/Results/Tests/QSA-HMAC-CBMC-384.json)
- [QSA-HMAC-CBMC-512](../SHA2/Results/Tests/QSA-HMAC-CBMC-512.json)
- [QSA-HMAC-FUNC-256](../SHA2/Results/Tests/QSA-HMAC-FUNC-256.json)
- [QSA-HMAC-FUNC-384](../SHA2/Results/Tests/QSA-HMAC-FUNC-384.json)
- [QSA-HMAC-FUNC-512](../SHA2/Results/Tests/QSA-HMAC-FUNC-512.json)
- [QSA-SHA2-CT-2](../SHA2/Results/Tests/QSA-SHA2-CT-2.json)
- [QSA-SHA2-CT-3](../SHA2/Results/Tests/QSA-SHA2-CT-3.json)
- [QSA-SHA2-CT-4](../SHA2/Results/Tests/QSA-SHA2-CT-4.json)
- [QSA-SHA2-PERF-HMAC-256](../SHA2/Results/Tests/QSA-SHA2-PERF-HMAC-256.json)
- [QSA-SHA2-PERF-HMAC-384](../SHA2/Results/Tests/QSA-SHA2-PERF-HMAC-384.json)
- [QSA-SHA2-PERF-HMAC-512](../SHA2/Results/Tests/QSA-SHA2-PERF-HMAC-512.json)

## Scope

The [applicability register](../SHA2/Results/applicability.json) identifies evaluated and remaining disciplines. Full dependency acceptance awaits QSA-13A. Historical NIST ACVTS Demo results remain tied to their recorded source and configuration. Separate X.509 encoded-profile qualification is not implied by the PBMAC1 API tests.
