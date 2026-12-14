# SHA-2 secure hash family | QSA-02

**Status: implementation qualification complete; scoped evidence consolidated; full transitive acceptance held.**

[Assurance catalogue](../../README.md) · [HMAC](../HMAC/README.md) · [HKDF](../HKDF/README.md) · [PBMAC1](../PBMAC1/README.md) · [Primary evidence](Results/README.md) · [Analytical review](Analysis/README.md)

## Technology and standards basis

SHA-256, SHA-384, SHA-512.

FIPS 180-4 specifies the digest algorithms. The compression functions use fixed-width modular additions, rotations, logical functions and fixed round schedules. Digest sizes are 256, 384 and 512 bits. Collision resistance and preimage resistance are distinct security properties; neither is proved by implementation tests.

[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) · [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) · [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) · [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) · [RFC 9879](https://www.rfc-editor.org/rfc/rfc9879)

## Final technical security assessment

All three digest variants agree with independent Python references over 28 message lengths, including empty input, padding and block boundaries, and the published abc compression fixtures. Streaming and one-shot equivalence and disposal were exercised in all 17 profiles. Selected GCC scalar SHA-256 and SHA-512 compression paths completed relational binary verification.

The results support a positive assessment of the evaluated implementation against its standardized construction and API contracts. The shared release and sanitizer matrix spans GCC and Clang scalar, SHA-NI, AVX2/BMI2, AVX2/SHA-NI, AVX-512, ARM64 scalar and ARM SHA extensions, and MSVC Windows scalar. Timing and formal models are narrower scalar targets. No timing nondetection or bounded model result is presented as a universal constant-time or correctness proof. See the [analytical review](Analysis/README.md) for explicit coverage and dependency dispositions.

## Qualification results and reproduction

The family campaign completed 39/39 intended jobs after a targeted infrastructure retry. All 39 original primary evidence archives are retained with matching GitHub digests and 922 independently verified internal manifest entries. The 17 implementation profiles completed 34 release/instrumented builds and 442 named group executions, plus 104 coverage group executions. See the [shared results](Results/results.json), [coverage](Results/coverage.json), [timing](Results/timing.json), [formal verification](Results/formal.json), [performance](Results/performance.json), and [claims](Results/claims.json). Family totals are shared and must not be summed over these four pages.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · [Qualification revision](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) · [Original workflow](https://github.com/QRCS-CORP/QSC/blob/2c9b2675cf4bda95942c7d296d8a065b7629ae8c/.github/workflows/assurance-sha2.yml) · [Campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140).

## Individual evidence records

- [QSA-SHA2-BINARY-001](Results/Tests/QSA-SHA2-BINARY-001.json)
- [QSA-SHA2-BINSEC-256](Results/Tests/QSA-SHA2-BINSEC-256.json)
- [QSA-SHA2-BINSEC-512](Results/Tests/QSA-SHA2-BINSEC-512.json)
- [QSA-SHA2-BINSEC-CONTROL-001](Results/Tests/QSA-SHA2-BINSEC-CONTROL-001.json)
- [QSA-SHA2-BINSEC-CONTROL-002](Results/Tests/QSA-SHA2-BINSEC-CONTROL-002.json)
- [QSA-SHA2-CBMC-CONTROL-001](Results/Tests/QSA-SHA2-CBMC-CONTROL-001.json)
- [QSA-SHA2-CBMC-CONTROL-002](Results/Tests/QSA-SHA2-CBMC-CONTROL-002.json)
- [QSA-SHA2-COV-001](Results/Tests/QSA-SHA2-COV-001.json)
- [QSA-SHA2-CT-0](Results/Tests/QSA-SHA2-CT-0.json)
- [QSA-SHA2-CT-1](Results/Tests/QSA-SHA2-CT-1.json)
- [QSA-SHA2-FUNC-256](Results/Tests/QSA-SHA2-FUNC-256.json)
- [QSA-SHA2-FUNC-384](Results/Tests/QSA-SHA2-FUNC-384.json)
- [QSA-SHA2-FUNC-512](Results/Tests/QSA-SHA2-FUNC-512.json)
- [QSA-SHA2-KAT-001](Results/Tests/QSA-SHA2-KAT-001.json)
- [QSA-SHA2-PERF-DIGEST-256](Results/Tests/QSA-SHA2-PERF-DIGEST-256.json)
- [QSA-SHA2-PERF-DIGEST-384](Results/Tests/QSA-SHA2-PERF-DIGEST-384.json)
- [QSA-SHA2-PERF-DIGEST-512](Results/Tests/QSA-SHA2-PERF-DIGEST-512.json)
- [QSA-SHA2-PREFLIGHT-001](Results/Tests/QSA-SHA2-PREFLIGHT-001.json)
- [QSA-SHA2-STATIC-001](Results/Tests/QSA-SHA2-STATIC-001.json)

## Scope

The [applicability register](Results/applicability.json) identifies evaluated and remaining disciplines. Full dependency acceptance awaits QSA-13A. Historical NIST ACVTS Demo results remain tied to their recorded source and configuration. Separate X.509 encoded-profile qualification is not implied by the PBMAC1 API tests.
