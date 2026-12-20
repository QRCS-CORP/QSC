# TLS 1.3 assurance

QSC implements TLS 1.3 for authenticated transport. QSA-12 qualifies the native regression suite, selected independent OpenSSL interoperability profiles, compiler and architecture diversity, dynamic instrumentation, and source-bound dependency reconciliation.

**Publication disposition:** Scoped execution evidence integrated and accepted within the qualified scope. The qualification is bound to production revision [`14d2dc39f796b82a447325c2654658ba543cba12`](https://github.com/QRCS-CORP/QSC/commit/14d2dc39f796b82a447325c2654658ba543cba12); the last execution revision is [`9ebc79dc2c91ca54581445148e1383d88d6ece7f`](https://github.com/QRCS-CORP/QSC/commit/9ebc79dc2c91ca54581445148e1383d88d6ece7f).

## Qualification results

| Evidence | Observed result |
|---|---:|
| Native test cases / stages | 184 / 37 |
| Native functional profiles | 10 |
| Functional case executions | 1,840 / 1,840 PASS |
| Independent OpenSSL role/profile combinations | 6 |
| Interoperability executions | 7 / 7 PASS |
| Total executed outcomes | 1,847 / 1,847 PASS |
| TLS executable line coverage | 7,373 / 9,624 (76.61%) |
| Branches executed | 4,778 / 6,065 (78.78%) |
| Branch outcomes taken | 2,816 / 6,065 (46.43%) |
| Selected upstream source matches | 223 / 223 |

Linux GCC and Clang, Windows MSVC, and macOS AppleClang ARM64 were represented. GCC and MSVC AVX2 passed. Address, undefined-behavior, leak and thread sanitizer instrumentation reported no diagnostics in the measured executions. Two AVX-512 runner preflights did not execute tests; the first interoperability harness build failure also produced no TLS outcome.

## Independent interoperability

OpenSSL 3.5.5 served as the independent local peer. Both QSC client and server roles passed authenticated handshakes and application exchange across the selected profiles.

| Cipher suite | Key exchange group | Certificate signature | Roles |
|---|---|---|---|
| TLS_AES_128_GCM_SHA256 | secp256r1 | ECDSA P-256/SHA-256 | Client, server |
| TLS_AES_256_GCM_SHA384 | secp384r1 | ECDSA P-384/SHA-384 | Client, server |
| TLS_CHACHA20_POLY1305_SHA256 | X25519 | ECDSA P-256/SHA-256 | Client, server |

The initial corrected client baseline is an additional passing execution, not an additional distinct profile.

## Evidence

- [Results register and individual tests](Results/README.md)
- [Technical assessment](Analysis/README.md)
- [Machine-readable results](Results/results.json), [claims](Results/claims.json), [coverage](Results/coverage.json), [applicability](Results/applicability.json)
- [Dependency evidence](Results/dependency-map.json), [primary evidence and runner references](Results/artifacts.json)
- [Integrity manifest](SHA256SUMS)

The evidence establishes the executed scope. Dedicated robustness, standalone bounded verification, formal protocol-model evidence and complete coverage-path disposition remain held; AVX-512 was not executed. Upstream acceptance conditions remain unchanged.
