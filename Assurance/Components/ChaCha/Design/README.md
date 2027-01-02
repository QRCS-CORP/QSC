# QSA-16 design basis and preliminary scope

The stream interface encrypts bytes, while the authenticated interface also checks records. The campaign evaluated both roles and tracked the state used between calls.

[Read the ChaCha assessment](../../../../Assurance-Reports/Components/ChaCha.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L580)

**Status: analytical preparation, not a final design assessment.**

The standardized construction is ChaCha20-Poly1305 as specified by [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html). The 256-bit stream profile uses a 96-bit nonce, 32-bit block counter and 20-round ARX core. ChaCha stream encryption applies the generated keystream to the message; the standard AEAD derives a one-time Poly1305 key at counter zero and processes payload beginning at counter one. The authenticator uses arithmetic modulo 2^130 - 5, a clamped multiplier and addition of the second half of the one-time key modulo 2^128. The authentication input is padded AAD, padded ciphertext and two little-endian 64-bit lengths. Each nonce must be unique for a given encryption key, and standalone Poly1305 keys are one-time keys. The final design assessment must maintain these assumptions and separate the confidentiality and authenticity claims.

The counter domain has 2^32 values, so the raw-stream mathematical limit from counter zero is 2^38 bytes, and the standard AEAD payload limit is 2^38 - 64 bytes. These are construction limits, not demonstrated native allocation limits. The QSC API retains the unused tail of a generated block; checked operations, final block exhaustion, and native size constraints must be reconciled against the actual implementation. The 128-bit legacy key profile has different constants and key expansion and is not the RFC 8439 profile. Reference equivalence for the legacy profile will not be treated as standardized interoperability or as an independent security reduction.

The component's evidence must separately evaluate initialization, key derivation, full and partial block handling, framing, one-time context lifecycle, authentication before plaintext release, and disposal. Source inspection identified the corresponding regions in the [preflight inventory](../Configurations/preflight.md). The [reference model](../References/reference.py) is independent of QSC source and expresses field arithmetic directly. The hosted [cross-check](../References/crosscheck.py) is prepared but unexecuted. The bounded and relational configurations do not constitute proofs of the construction's cryptographic security.

The final technical security assessment must reconcile the actual qualification data, RFC design basis, relevant security literature, native API and legacy variant boundaries, and the accepted shared utility evidence. No final claim has been accepted in this draft.
