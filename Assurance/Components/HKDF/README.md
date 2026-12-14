# HKDF extract-and-expand key derivation | QSA-02

**Status: implementation qualification complete; scoped evidence consolidated; full transitive acceptance held.**

[Shared SHA-2 family qualification](../SHA2/README.md) · [Assurance catalogue](../../README.md) · [SHA2](../SHA2/README.md) · [HMAC](../HMAC/README.md) · [PBMAC1](../PBMAC1/README.md) · [Primary evidence](../SHA2/Results/README.md) · [Analytical review](../SHA2/Analysis/README.md)

## Technology and standards basis

HKDF-SHA-256, HKDF-SHA-384, HKDF-SHA-512.

RFC 5869 specifies extraction by HMAC and counter-based expansion. The maximum output is 255 digest blocks (8,160, 12,240 and 16,320 bytes, respectively). HKDF derives keying material; it is not a password-hardening function.

[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) · [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) · [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) · [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) · [RFC 9879](https://www.rfc-editor.org/rfc/rfc9879)

## Final technical security assessment

All three variants agree with independent extract and expand references, including empty salt/info, output length zero and the maximum output. RFC 5869 case 1 was exercised. Six scalar expand timing executions detected no timing difference, and CBMC verified the selected oversized-expand and undersized-extract rejection contracts.

The results support a positive assessment of the evaluated implementation against its standardized construction and API contracts. The shared release and sanitizer matrix spans GCC and Clang scalar, SHA-NI, AVX2/BMI2, AVX2/SHA-NI, AVX-512, ARM64 scalar and ARM SHA extensions, and MSVC Windows scalar. Timing and formal models are narrower scalar targets. No timing nondetection or bounded model result is presented as a universal constant-time or correctness proof. See the [analytical review](../SHA2/Analysis/README.md) for explicit coverage and dependency dispositions.

## Qualification results and reproduction

The family campaign completed 39/39 intended jobs after a targeted infrastructure retry. All 39 original primary evidence archives are retained with matching GitHub digests and 922 independently verified internal manifest entries. The 17 implementation profiles completed 34 release/instrumented builds and 442 named group executions, plus 104 coverage group executions. See the [shared results](../SHA2/Results/results.json), [coverage](../SHA2/Results/coverage.json), [timing](../SHA2/Results/timing.json), [formal verification](../SHA2/Results/formal.json), [performance](../SHA2/Results/performance.json), and [claims](../SHA2/Results/claims.json). Family totals are shared and must not be summed over these four pages.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · [Qualification revision](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) · [Original workflow](https://github.com/QRCS-CORP/QSC/blob/2c9b2675cf4bda95942c7d296d8a065b7629ae8c/.github/workflows/assurance-sha2.yml) · [Campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140).

## Individual evidence records

- [QSA-HKDF-CBMC-001](../SHA2/Results/Tests/QSA-HKDF-CBMC-001.json)
- [QSA-HKDF-FUNC-256](../SHA2/Results/Tests/QSA-HKDF-FUNC-256.json)
- [QSA-HKDF-FUNC-384](../SHA2/Results/Tests/QSA-HKDF-FUNC-384.json)
- [QSA-HKDF-FUNC-512](../SHA2/Results/Tests/QSA-HKDF-FUNC-512.json)
- [QSA-SHA2-CT-5](../SHA2/Results/Tests/QSA-SHA2-CT-5.json)
- [QSA-SHA2-CT-6](../SHA2/Results/Tests/QSA-SHA2-CT-6.json)
- [QSA-SHA2-CT-7](../SHA2/Results/Tests/QSA-SHA2-CT-7.json)
- [QSA-SHA2-PERF-HKDF-256](../SHA2/Results/Tests/QSA-SHA2-PERF-HKDF-256.json)
- [QSA-SHA2-PERF-HKDF-384](../SHA2/Results/Tests/QSA-SHA2-PERF-HKDF-384.json)
- [QSA-SHA2-PERF-HKDF-512](../SHA2/Results/Tests/QSA-SHA2-PERF-HKDF-512.json)

## Scope

The [applicability register](../SHA2/Results/applicability.json) identifies evaluated and remaining disciplines. Full dependency acceptance awaits QSA-13A. Historical NIST ACVTS Demo results remain tied to their recorded source and configuration. Separate X.509 encoded-profile qualification is not implied by the PBMAC1 API tests.
