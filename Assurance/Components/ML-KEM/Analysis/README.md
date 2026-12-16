# QSA-07A design and source reconciliation

Source baseline: 737eefa77d2a0f59a0fdf7efc10e85a132ac8c92.

The reference dimensions were reconciled against FIPS 203, Table 2 and Table 3. The standardized parameter sets have module rank 2, 3 or 4 and use the common polynomial degree 256 and modulus 3329. The QSC-specific rank-5 extension uses the same degree and modulus, with eta1/eta2 = 2 and compression widths du = 11, dv = 5. It has no standardized parameter designation or independently established security category in this campaign.

| Profile | k | eta1 | eta2 | du | dv | ek bytes | dk bytes | ciphertext bytes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 2 | 3 | 2 | 10 | 4 | 800 | 1632 | 768 |
| ML-KEM-768 | 3 | 2 | 2 | 10 | 4 | 1184 | 2400 | 1088 |
| ML-KEM-1024 | 4 | 2 | 2 | 11 | 5 | 1568 | 3168 | 1568 |
| QSC Kyber-1280 | 5 | 2 | 2 | 11 | 5 | 1952 | 3936 | 1920 |

The dimensions follow ek = 384k + 32, dk = 768k + 96, ciphertext = 32(k du + dv), and shared secret = 32 bytes. Parameter-qualified translation units independently select and compile each profile. Selected interfaces use the three standardized TLS security-class selections. The FIPS 203 external interface and deterministic internal test interfaces are distinct; the fixed-size C interfaces require correctly allocated arrays.

The approved AVX2 bounds correction corresponds to the reference project's full-load extent checks. The approved NEON correction expresses the intended low-16-bit modular multiplication explicitly. Both source blobs match the owner-reviewed corrections; execution evidence on the amended source is separate from the earlier campaign.

The [independent Kyber-1280 reference workflow](../../../../.github/workflows/assurance-ml-kem-reference.yml) uses a parameterized independent implementation, first calibrated against 180 public FIPS 203 keygen, encapsulation and decapsulation cases. This establishes a reference method, not a completed result until its execution is reviewed. It does not establish a new security category or a general constant-time proof.

[Dependency source reconciliation](dependency-source-identity.json). Exact matched source identities are necessary but not sufficient for property inheritance. The randomness callback is an external composition boundary. Upstream acceptance is recorded without re-running unrelated foundation campaigns.

References: [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final); [original Kyber source revision](https://github.com/pq-crystals/kyber/tree/3edd5af5991927164edd4aacebfcbee00b8064e7); [independent reference revision](https://github.com/GiacomoPope/kyber-py/tree/c44e96cbec11ff3a47d83aeed9e6eae988be6e53).
