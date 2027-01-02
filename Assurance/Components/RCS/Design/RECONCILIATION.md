# RCS design reconciliation — author review

This document records the original correspondence review. The later declaration index identifies the model statements checked separately.

[Implementation results](../../../../Assurance-Reports/Components/RCS.md) · [Model evidence](../../../../Assurance-Reports/Lean4/RCS.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/RCS/Design/RECONCILIATION.md)

Source: [6b9f223b84b0614557d4051892786a0fcdbaa914](https://github.com/QRCS-CORP/QSC/commit/6b9f223b84b0614557d4051892786a0fcdbaa914). Original design and research author: John G. Underhill. The exact historical specification, formal paper and November 2025 implementation analysis were retrieved in run 49020494824, artifact 16636148242. Their Git blob identities are respectively 31fa46b0df974d41da1c0dada3a172614135fac5, 8f1e6a8318fc586716fe9814178a78a1f5c55ca1 and b44e6b629f22dc7aaeebe8f6b0069c3d0e9e4084. The original documents are preserved unchanged.

## Current implementation reconciliation

| Variant | Default / extended rounds | Key and tag | Block and nonce | Round-key bytes default / extended | MAC-key slice offset default / extended |
|---|---:|---:|---:|---:|---:|
| RCS-256 | 14 / 22 | 32 bytes | 32 bytes | 480 / 736 | 544 / 816 |
| RCS-512 | 21 / 30 | 64 bytes | 32 bytes | 704 / 992 | 720 / 1008 |

Both profiles use full-round (24-round) KMAC. The formal paper section 2.1 Tables 1 and 2 instead describe 22/30 as standard and a historical reduced-round option with KMAC-R12. The specification sections 2 and 7 and November 2025 report chapter 1 likewise require revision to describe the current source; QMAC is not the current authenticated profile. The 512-bit cSHAKE/KMAC profile is a QSC extension. cSHAKE produces nonoverlapping round-key and MAC-key slices, but joint pseudorandomness is an assumption rather than a consequence of nonoverlap. Profile selection is a deployment parameter; the review does not assume independence of keys across profiles. Contexts require disjoint consumed counter ranges, consistent AAD/chunk framing, quarantine of earlier non-final output and no concurrent sharing. Finalization authenticates the current chunk before release on decrypt.

## Assessment of the existing formal analysis

* Section 6.1 Theorem 6.1: the single-call confidentiality hybrid is conditional on joint derived-key pseudorandomness and the PRP assumption for the specific Rijndael-256 profile. The switching term for sigma distinct 256-bit counter blocks is bounded by sigma²/2^257. The original paper additionally bounds random interval overlap by qE sigma/2^256. Keep these distinct from empirical evidence, specify usage limits, and do not transfer an extended-profile assumption to the default as a proven trail bound.
* Section 6.2 Lemma 6.2 and Theorem 6.3: transcript injectivity and fresh-message reduction must be reviewed under the exact admitted API grammar. The paper assumes single-call fresh contexts; the general API admits retained state, multiple AAD calls and multiple chunks. Treat the paper's single-call result as conditional on the stipulated framing and MAC assumption. Full chained-state integrity requires a separate experiment and reduction.
* Section 6.3 Theorem 6.4: the Encrypt-then-MAC composition argument is conditional on its confidentiality and integrity premises and the stated rejection semantics. Qualification supports rejection of the current final chunk; earlier non-final plaintext remains quarantined. A one-shot composition result is not a theorem for the entire stateful interface.
* Section 6.4: key commitment is explicitly a generic-model argument, not a proved commitment theorem. Section 5.3 related-key statements require a related-key assumption or a restricted experiment rather than ordinary PRF security alone. Section 6.5 and post-quantum discussion require a specified multi-user or quantum experiment and profile-specific assumptions. Do not assign an unconditional security strength by equating key/tag size with full construction security.

The exact reference S-box, ShiftRows and column algebra checks establish the recorded permutation and MDS properties (69 nonzero square minors, branch number 5). The nine Z3 obligations establish integer arithmetic and disjoint key-output slices, within their recorded model. Neither establishes full-round PRP or full stateful AEAD security. No new cryptanalytic theorem or attack is asserted. Author approval and resolution of the remaining profile-specific and chained-state obligations are required before publishing a revised formal paper or unconditional design claims.
