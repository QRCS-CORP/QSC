# HQC technical assessment

Native functional conformance is supported by 432 passing named groups over 54 build configurations in 18 native profiles. The seeded digests are QSC-local regression evidence, not an independent upstream KAT. The explicit parameter interfaces exercise seeded correctness, selected negative checks and compact-key handling. AVX-512 host-profile execution uses the AVX2/PCLMUL HQC backend; ARM64 uses the reference HQC backend. No production source change was required.

## Remaining acceptance obligations

- Independent comparison with the applicable upstream HQC specification revision and vectors, including exact compact-key serialization correspondence.
- Dedicated static analysis, source and branch coverage.
- Extended API boundary, lifecycle and concurrent-context qualification.
- Dedicated fuzz and native fault qualification.
- Targeted timing, formal, binary relational and interprocedural semantic review.
- Acceptance of shared SHAKE, SHA-3, memory, arithmetic and random-provider dependencies for matching revisions and configurations.

[Results](../Results/results.json) · [Applicability](../Results/applicability.json) · [Dependencies](../Results/dependency-map.json)
