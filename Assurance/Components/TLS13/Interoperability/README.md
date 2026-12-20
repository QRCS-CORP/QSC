# Independent TLS 1.3 interoperability

QSA-12-INTEROP-001 is an isolated positive conformance test. The QSC TLS client connects only to a runner-local OpenSSL server. The profile uses TLS_AES_128_GCM_SHA256, P-256 key establishment and ECDSA-P256/SHA-256 authentication. A disposable CA and a localhost certificate are generated in the runner and removed at exit; private keys are not retained. The test verifies the certificate-authenticated handshake, negotiated suite and group, and reception of an encrypted public HTTP response. The exact OpenSSL version is retained in the job evidence.

The test is scoped to the client role and the named profile. No result is accepted before execution review. Production source and legacy tests are unchanged.
