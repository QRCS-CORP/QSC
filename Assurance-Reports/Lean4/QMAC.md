# QMAC message authentication

**Lean proved that QMAC produces the same tag for every partition of the same message.** The authentication proof also bounds the chance that a verifier accepts a forgery. The bound depends on how well an observer can distinguish the pair of values derived by cSHAKE256 from the output of a random function.

[Lean 4 assurance](README.md) · [QSC assurance](../README.md) · [Shared functions](Primitives.md) · [Security assumptions](Quantitative.md) · [Integration](Integration.md)

**13 statements through QSA-LEAN-12** · 10 exact and 3 conditional · Lean 4.37.0

The [eight shared Keccak and QMAC results](KeccakSecurity.md) in QSA-LEAN-13 extend this analysis. The proof directory counts them separately.

## How a message becomes a tag

1. **Derive the two values.** QMAC gives cSHAKE256 a 32-byte master key as input, a 32-byte nonce as the function name and the optional information string as customization. In the first 64 output bytes, positions 0–31 supply the field multiplier H and 32–63 supply the mask F.
2. **Frame the message.** Append the byte `80` in hexadecimal, then enough zero bytes to complete a 32-byte block. Append another block containing the original byte count in eight little-endian bytes, 23 zero bytes and a final `01`. The byte count must be below 2⁶⁴.
3. **Accumulate and mask.** Start at zero. For each framed block B, replace the accumulator Y with (Y + B)H. Add F once at the end and encode the result as a full 32-byte tag. Addition in this field is bitwise XOR.

The encoding assigns the low bits to the first byte. Lean proved that the polynomial X²⁵⁶ + X¹⁰ + X⁵ + X² + 1 is irreducible over the two-element field and that the modeled multiplication and reduction implement arithmetic in the resulting field of 2²⁵⁶ elements.

### A 33-byte message in three updates

| Update | Complete message blocks processed so far | Bytes waiting for the next step |
|---|---|---|
| 31 bytes | 0 | 31 |
| 1 more byte | 1 | 0 |
| 1 more byte | 1 | 1 |

Finalization adds the marker and zeros to the remaining byte, then processes the separate length block. The same three framed blocks result from a single 33-byte call. An empty stream uses initialization followed directly by finalization. The one-call interface requires a nonempty message.

## What the probability bound measures

A forgery succeeds when a verifier accepts a valid message and tag combination that the issuing service did not already supply for the same nonce and customization. Replaying an issued combination can produce a valid verification result. It earns no success in this experiment. The observer can choose each new request after seeing earlier responses.

The analysis uses one uniformly random secret key. The caller must issue at most one tag for each nonce under that key, including across different customization strings. Verification compares all 32 tag bytes. The proof covers a finite classical interaction with fixed request and work limits.

| Symbol | Meaning |
|---|---|
| n | Largest permitted message length in bytes |
| d | Maximum number of framed blocks, equal to ⌊n / 32⌋ + 2 |
| q and v | Maximum tags issued and verification attempts, respectively. Repeated checks count toward v. |
| ε | Upper bound on the difference in a test’s acceptance probabilities when the real derivation is replaced by one random function returning both H and F per input |

**Probability of at least one forgery ≤ min(1, ε + v × d / 2²⁵⁶).**

The exact part of the argument starts with the formal polynomial defined by each frame. Its linear coefficient contains the length block, so the message remains identifiable even with leading zero blocks. Distinct messages give distinct formal polynomials. At a uniformly random H, the probability that their evaluations have a specified difference is at most min(1, d / 2²⁵⁶). The adaptive proof accounts for repeated queries against the same hidden values.

The [joint derivation proof](KeccakSecurity.md) permits ε = η + δ. The first term covers the change to an ideal permutation and the second covers the change to a random reply table. Both estimates remain open.

The extra ε covers the joint derivation over the whole interaction. Its estimate must cover the simulation, including up to q + v derivations, (q + v)d block steps and the local and byte-processing work. With no verification attempts, the success probability is zero.

**Numerical example.** A 1 MiB message limit gives d = 32,770. With at most 2³² checks, the ideal contribution is below 2⁻²⁰⁸. If external evidence establishes ε ≤ 2⁻¹²⁹ for that workload, the complete upper bound is at most 2⁻¹²⁸. This example illustrates the assumption required for the target. The integration proof establishes the cSHAKE byte mapping and leaves the numerical value of ε open.

The bound applies to one key and full tags. Nonce reuse for issuance, truncated tags, quantum queries and implementation leakage fall outside this experiment.

## Proof and evidence index

The QMAC model follows [QSC source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c) and its [public interface](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.h) at revision `58fcb80`. The source mapping is a manual review. Lean checks the mathematical model. The linked records identify the statement, assumptions, source hashes and verification job.

Each ID opens the Lean declaration file. **Exact** results cover every case in the stated domain. **Conditional** results require the named assumptions.

### Construction

[Design report](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/README.md) · [Claim register](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/claims.json)

| Proof | Class | What the proof establishes | Evidence |
|---|---|---|---|
| [QMAC-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Field/FieldModel.lean) | Exact | Every 32-byte block represents exactly one field element. The two reduction steps agree with field multiplication. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Field/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Field/Results/evidence-review.json) |
| [QMAC-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Framing/FramingModel.lean) | Exact | Equal frames or equal formal polynomials imply equal messages, including empty input and leading zeros. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Framing/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Framing/Results/evidence-review.json) |
| [QMAC-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Streaming/StreamingModel.lean) | Exact | All message partitions preserve the pending bytes, count, accumulator and final tag. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Streaming/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Streaming/Results/evidence-review.json) |
| [QMAC-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Difference/DifferenceModel.lean) | Exact | For distinct messages and a uniform multiplier, the probability of a fixed evaluation difference is at most d / 2²⁵⁶. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Difference/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Difference/Results/evidence-review.json) |
| [QMAC-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Authentication/AuthenticationModel.lean) | Conditional | The joint derivation assumption transfers the ideal bound to adaptive full-tag verification. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Authentication/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Authentication/Results/evidence-review.json) |

### Quantitative results

[Derivations and examples](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Quantitative/README.md) · [Checked statements](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Quantitative/Results/evidence-review.json)

| Proof | Class | What the proof establishes |
|---|---|---|
| [L06-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Quantitative/QmacRows.lean) | Exact | The byte interface preserves the nonce, customization and both 32-byte values, including their joint distribution in the ideal model. |
| [L06-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Quantitative/QmacTransfer.lean) | Exact | Converting between bytes and field blocks preserves the observer’s responses, costs and distinguishing advantage. |
| [L06-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Quantitative/QmacLimits.lean) | Exact | The message cap determines the block count and the arithmetic limit on verification attempts for a probability target. |
| [L06-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Quantitative/QmacGuarantee.lean) | Conditional | The quantitative bound applies to the authentication experiment when the derivation estimate covers the simulation. |
| [L06-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/QMAC/Design/Lean4/Quantitative/QmacExamples.lean) | Conditional | The message boundaries, replay example and conditional numerical target satisfy the stated limits. |

### Integration with the shared primitives

[Integration report](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/README.md) · [Checked statements](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/Results/evidence-review.json)

| Proof | Class | What the proof establishes |
|---|---|---|
| [L12-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/QmacIntegration.lean) | Exact | Every requested byte agrees with the named cSHAKE256 function at the same position. |
| [L12-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/QmacIntegration.lean) | Exact | H and F are consecutive halves of one 64-byte response. |
| [L12-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/QmacIntegration.lean) | Exact | The derived pair gives the same tag in the keyed model, the streaming computation and the polynomial evaluation. |

## Corresponding implementation record

All 28 jobs and 78 named groups passed. The comparison checked the computed tag bytes and the arithmetic used to produce them. The [QMAC implementation report](../Components/QMAC.md) identifies the tested builds and procedures. The [proof directory](Evidence.md) lists the checked statements separately. A match on a recorded input cannot by itself establish correspondence between the whole implementation and the mathematical model.
