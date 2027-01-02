# QSA-05C technical review and acceptance disposition

QMAC authenticates a message that may arrive in several pieces. An application should obtain the same tag for identical inputs even when its read boundaries change. The implementation observations cover the measured builds. The Lean report separately identifies the input and nonce conditions for its conclusions.

[Read the QMAC assessment](../../../../Assurance-Reports/Components/QMAC.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L655)

The independent field model establishes irreducibility of the specified modulus and verifies the linear fold model in its mathematical scope. This is separate from native implementation equivalence and the full MAC security argument. The polynomial-root argument depends on the specified framing, key derivation, nonce discipline and verification assumptions. Formal-paper reconciliation, complete semantic review and upstream dependency acceptance remain open.

The retained exact native binaries, disassembly, compiler diagnostics, timing traces, model scripts and solver transcripts are available through [primary archives](../Results/artifacts.json). Byte integrity and record indexing are not a complete semantic machine-code review. The [original workflow](https://github.com/QRCS-CORP/QSC/blob/fd40722c5a0a4ca3cd10813a0e35e19ec2455133/.github/workflows/assurance-qmac.yml) and [tested revision](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) define the reproduced scope.
