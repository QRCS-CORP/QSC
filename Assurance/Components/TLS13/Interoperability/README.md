# Independent TLS 1.3 interoperability

QSA-12-INTEROP-001 exercises a QSC client against an isolated OpenSSL server. QSA-12-INTEROP-002 exercises an isolated OpenSSL client against a QSC server. Only the runner-local loopback interface is used. A disposable CA and a localhost certificate are generated in the runner and removed at exit; private keys are not retained. Each test requires the selected TLS 1.3 cipher suite and negotiated group, authenticated handshake and encrypted public HTTP application exchange. The server-side test also requires orderly TLS shutdown and OpenSSL certificate verification.

| Profile | Cipher suite | Key establishment | Authentication |
|---|---|---|---|
| 1 | TLS_AES_128_GCM_SHA256 | P-256 | ECDSA-P256/SHA-256 |
| 2 | TLS_AES_256_GCM_SHA384 | P-384 | ECDSA-P384/SHA-384 |
| 3 | TLS_CHACHA20_POLY1305_SHA256 | X25519 | ECDSA-P256/SHA-256 |

Each role and profile is an independent Linux FULL/BASELINE Release runner execution. Actual OpenSSL version, negotiated identifiers, outcomes and logs are retained. Results are accepted only after review. Historical execution 50673515991 established profile 1 in the QSC client role; the expanded campaign has not yet been reviewed.
