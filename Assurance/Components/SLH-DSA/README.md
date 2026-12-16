# QSA-08B SLH-DSA (SPHINCS+)

Source baseline: `0b0971465700d73aa1bc27854e97826b07871cbf`.

## Native qualification

The campaign covers FIPS 205 SHAKE-128s/f, 192s/f and 256s/f using parameter-qualified seeded key generation, deterministic and randomized signatures where fixture modes are present, verification, exact signature sizes, attached lifecycle and context handling. The 512s QRCS extension and the configured legacy API have separately identified round-trip tests. Native profiles retain public fixture provenance, compiler/backend identity, release disassembly, sanitizer records, coverage, static diagnostics and signing/verification measurements. Public synthetic randomness is used strictly for reproducible testing.

[Fixture preparation](References/prepare_vectors.py) · [Harness](Harness/slhdsa_vectors.c) · [Native runner](Runners/qualify.py)

Execution review remains open.
