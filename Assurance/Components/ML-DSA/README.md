# QSA-08A ML-DSA

Source baseline: `c7a37bcfe3c845ebdf039fd6ba23dde72f5b5aa7`.

## Native qualification

The campaign covers the pure-message FIPS 204 external interface using the existing Dilithium API names. Parameter-qualified and parameter-selected APIs are executed for each of ML-DSA-44, ML-DSA-65 and ML-DSA-87, in deterministic and hedged signing configurations.

| Parameter set | Public key (bytes) | Private key (bytes) | Signature (bytes) |
|---|---:|---:|---:|
| ML-DSA-44 | 1312 | 2560 | 2420 |
| ML-DSA-65 | 1952 | 4032 | 3309 |
| ML-DSA-87 | 2592 | 4896 | 4627 |

The pinned NIST ACVP public fixture corpus provides 75 key-generation, 45 deterministic signature-generation, 45 hedged signature-generation and 45 signature-verification cases. Verification includes positive and negative fixtures. The harness compares exact outputs, validates recovered messages, and exercises context and signature rejection. Prehash and internal mu interfaces are outside this native API scope; their source groups are retained in the applicability record.

[Harness](Harness/mldsa_vectors.c) | [Reference preparation](References/prepare_vectors.py) | [Runner](Runners/qualify.py)

The native matrix retains compiler and host identities, source and binary hashes, functional records, sanitizer logs, coverage, analyzer diagnostics and release disassembly. Results remain subject to review. The fixture random callback is synthetic and does not establish deployed entropy quality.

## Extended qualification

The arithmetic, encoding, rejection sampling, signing leakage model, fuzzing, performance, and inherited SHAKE and arithmetic utility properties require separate scoped review. In particular, rejection-loop variation is not automatically a secret-dependent timing finding or evidence of constant-time signing. The threat model and compiled implementation must be evaluated independently. No production code or shared catalogue changes are included.
