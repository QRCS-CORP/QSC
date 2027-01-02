# QSA-16 technical review and acceptance disposition

The stream interface encrypts bytes, while the authenticated interface also checks records. The campaign evaluated both roles and tracked the state used between calls. The shared total includes the standalone Poly1305 checks. Identify the interface before applying a result to a record format.

[Read the ChaCha assessment](../../../../Assurance-Reports/Components/ChaCha.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L580)

The standardized 256-bit ChaCha20-Poly1305 construction uses RFC 8439 as its design basis. The 128-bit legacy profile is a distinct compatibility construction. Preserve nonce uniqueness, counter bounds and one-time Poly1305 key requirements. Reference, lifecycle, timing and selected formal results characterize the evaluated interfaces, operations and backend configurations. Expanded standards vectors, semantic review and dependency reconciliation remain acceptance obligations.

The retained exact native binaries, disassembly, compiler diagnostics, timing traces, model scripts and solver transcripts are available through [primary archives](../Results/artifacts.json). Byte integrity and record indexing are not a complete semantic machine-code review. The [original workflow](https://github.com/QRCS-CORP/QSC/blob/f81cb304d64678a080aab9c2e701096a9c87d572/.github/workflows/assurance-chacha-poly1305.yml) and [tested revision](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) define the reproduced scope.
