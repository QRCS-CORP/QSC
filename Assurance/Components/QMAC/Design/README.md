# QMAC design evidence, QSA-05C

QMAC authenticates a message that may arrive in several pieces. An application should obtain the same tag for identical inputs even when its read boundaries change. The [Lean 4 report](../../../../Assurance-Reports/Lean4/QMAC.md) identifies the separate mathematical statements and their assumptions.

[Read the QMAC assessment](../../../../Assurance-Reports/Components/QMAC.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L655)

## Construction and interpretation

The source uses 32-byte field blocks and tags in little-endian polynomial order, with modulus `x^256 + x^10 + x^5 + x^2 + 1`. The cSHAKE256 output provides a hash subkey H and finalization mask F. The recurrence is `(Y XOR B) H`, starting at zero. A final 0x80-padded block and a separate encoded byte-length block complete the framing. The final tag is Y XOR F. An empty message is supported by initialize/finalize, not by the legacy one-shot API. The recommended key and nonce are 32 bytes; other accepted lengths are compatibility fixtures, not separate security profiles.

## Security scope

Unique nonces for new messages under a master key are a caller invariant, not an enforced API feature. The construction's authentication argument is conditional on secure subkey derivation, full-width tag verification, proper framing, representable cumulative byte lengths, and correct nonce management. A polynomial-root bound applies to distinct framed polynomials under independently uniform field keys; a concrete multi-user or chosen-verification-query claim additionally requires a precise adversary model and a reduction for the cSHAKE-derived material. The field size alone does not establish a 256-bit system-level security claim. The separate field model tests irreducibility and linear reduction; it is not a proof of the C implementation or whole-MAC security. No forgery demonstrations or nonce-reuse experiments are in this campaign.

## Remaining analytical obligations

Reconcile the formal paper and specification with the immutable source; inspect semantic machine code, key-derivation dependency evidence, tag comparison at integrating call sites, and the applicable cumulative-length and key-use policy. Bound all claims to executed profiles and modeled contracts. Publication requires review of actual retained artifacts.
