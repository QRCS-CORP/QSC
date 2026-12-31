# RCS-05 · Fresh-context security

**Checked conditional · 2026-12-31 Eastern · QSA-LEAN-03 · QRCS-LEAN-1.0**

[Theorem](FreshSecurity.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/b56c820e4a8c84c2cba2cee721aadfc2641b357c) · [Run 52910716834](https://github.com/QRCS-CORP/QSC/actions/runs/52910716834) · [Job 163807244488](https://github.com/QRCS-CORP/QSC/actions/runs/52910716834/job/163807244488) · [Review](Results/evidence-review.json) · [Retained artifact](Results/QSA-LEAN-03_RCS-05_18306384754.zip)

The proof bounds the probability of first fresh acceptance and the privacy advantage of an adaptive classical strategy. It covers a fresh cipher context for each record, using one master key across the experiment. Its conclusions depend on three explicit primitive bounds and their applicability to the proof's simulators.

## Checked bounds

Define U = D + P + σ(σ−1)/2^257 and J = D + F + v/2^t. Here σ bounds encryption blocks, v bounds verification attempts, and t is the full tag width in bits. The integer product is zero when σ is zero or one.

| Experiment | Quantity measured | Upper bound |
|---|---|---|
| Encryption privacy | Absolute deviation of correct guessing probability from 1/2 with verification forced to reject | min(1/2, U) |
| Ciphertext integrity | Probability of at least one fresh acceptance, for either fixed challenge bit | min(1, J) |
| Authenticated encryption | Absolute deviation from 1/2 with live decryption of eligible submissions | min(1/2, U + J) |

The composition charges D once in each reduction. All probabilities use exact rational counts. The [final proof](FreshBounds.lean) averages over a fair hidden bit, a uniformly sampled master key and independent finite strategy coins. It quantifies over all four profiles.

| Profile | Rounds | Rate in bytes | Key bits | Tag bits t |
|---|---:|---:|---:|---:|
| RCS-256 default | 14 | 136 | 256 | 256 |
| RCS-256 extended | 22 | 136 | 256 | 256 |
| RCS-512 default | 21 | 72 | 512 | 512 |
| RCS-512 extended | 30 | 72 | 512 | 512 |

## Assumptions and scope

[The primitive games](FreshPremises.lean) define the following absolute distinguishing gaps. Every gap is profile-specific. All simulations use the same public Keccak environment. `Covered` requires the admissible test classes to contain both joint tests, the block tests for each companion MAC key and the tag tests for each companion schedule. Membership and the nonnegative gap bounds are theorem arguments.

| Symbol | Real experiment | Replacement |
|---|---|---|
| D | Derive all round-key bytes and the MAC key using one uniform master, the authenticated name and fixed customization | Sample a uniform schedule and an independent uniform MAC key |
| P | Encrypt little-endian counter blocks with the specified RCS profile under a uniform schedule | Sample successive outputs without replacement on distinct inputs |
| F | Initialize one-shot KMAC anew for each input under a single uniform MAC key and return the full tag | Sample one consistent uniform function on the bounded byte-string domain |

Lean checks the implication. The three gap values and the resource eligibility of the tests require external justification. The [key layout](../Layout/README.md) establishes disjoint byte positions. It supplies no pseudorandomness estimate. The keyed block inverse alone supplies no bound on P. The one-shot premise F covers only fresh contexts.

## Record and replay rules

[The strategy](FreshGame.lean) is an adaptive tree. Each encryption request supplies two equal-length messages with the same public nonce and AAD. A single fair bit selects the side throughout the experiment. Taking identical alternatives permits ordinary encryption requests. The public schedule fixes AAD widths and a payload width for each nonce. Each admitted record processes AAD in order and uses one final payload call. The initial counter, encoded lengths, full tag and host limits must fit.

[The input model](FreshInputs.lean) assigns each authenticated byte string a length-preserving table address. Its identity proof uses the fixed AAD widths to locate and recover the 32-byte nonce. It then uses [RCS-04 transcript decoding](../Record/README.md) to identify the AAD and ciphertext. [The fresh-context adapter](FreshBridge.lean) connects these addresses and the exact RCS-02 key material to the actual modeled sender and receiver.

Issued transcript addresses are ineligible for decryption. At such an address the only matching tag is the previously issued full tag, so the filter excludes challenge decryption and exact replay. A new address can be checked repeatedly. A fresh full-tag match releases the complete plaintext. A rejection releases nothing. No unauthenticated partial output crosses this interface.

## Why the bounds hold

1. **Encryption privacy.** The joint simulator replaces both key slices at cost D. After conditioning on the independent MAC key, the [block simulator](FreshView.lean) answers tag queries locally and follows the forced-rejection branch for each verification. The [counter trace](../Counter/README.md) has no duplicate addresses. This permits the lazy permutation experiment to supply a uniformly chosen ordered injection of σ blocks, including unused positions after early termination.
2. **Sampling and hiding.** The [switching proof](FreshSwitch.lean) counts injections and bounds the change for any observation by σ(σ−1)/2^257. With independent pads, a [bijection on the block tape](FreshBlind.lean) preserves prior positions and couples the two equal-length challenge alternatives. The adaptive branches see identical ciphertexts, hence identical local tags. This step includes empty records and tails.
3. **Integrity.** A separate joint simulation costs D. Conditioning on the independent round keys gives the [full-tag test](FreshAudit.lean). The one-shot KMAC replacement costs F. The [ideal proof](FreshIdeal.lean) partitions tables by disclosed responses and counts fresh guesses against the same table along the rejection path. The first fresh match costs at most v/2^t. The argument does not require independent outcomes for repeated guesses.
4. **Composition.** The [hybrids](FreshHybrid.lean) couple live and always-rejecting decryption under the same master and strategy coins. Until the first fresh acceptance the strategies have the same view. The probability of that event bounds the additional privacy loss. The [finite product](FreshProduct.lean) and [averaging](FreshMass.lean) results preserve these bounds under independent coins.

## Resource accounting

| Budget | Meaning |
|---|---|
| h | Maximum encryption issues and genuine tag disclosures |
| v | Maximum submitted verification attempts, conservatively including prefiltered submissions |
| σ | Sum of individual encryption block charges ceil(n / 32), at most 2^256 |
| L | Total authenticated input bytes over issues and checks |
| T | Total charged local strategy work, including one interface step per node |

Each encryption reserves a distinct starting nonce, even for an empty record. The ledger enforces disjoint consumed counter ranges and a representable full-width successor. The authenticated input charge for a payload of n bytes is 32 + n + 8 plus the sum of length + 4 for each nonempty AAD field. The tag test makes at most h + v oracle calls and consumes at most L encoded bytes. The block test uses at most σ block calls. Each derivation test uses one joint reply.

[The time bound](FreshCost.lean) is setup + T + σ × block + (h + v) × record + L × byte, using nonnegative costs in a common unit. Setup includes fixed customization and key preparation. The per-record coefficient covers schedule handling, history lookup, keyed initialization, finalization and the full tag. The integrity simulator stops at its first successful guess and never needs to decrypt it. These are symbolic charges. Applying a concrete primitive estimate requires a justified cost model and simulator eligibility at this budget.

## Checked example

[The example](FreshExample.lean) uses two one-byte encryption requests and one fresh one-byte check, each with one AAD byte. The three nonces are distinct. Each frame occupies 46 bytes. Lean checks h = 2, v = 1, σ = 2, L = 138 and T = 8 for all four profiles. The switching term is 1/2^256. With illustrative D = P = F = 1/1000 the uncapped combined expression is below 1/2 for each profile. These values demonstrate that the formula can be informative. They are not estimates of the primitive gaps.

## Review and evidence

The [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_formal.pdf), sections 2 and 6, and [specification](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_specification.pdf) provide the design context. The [profile reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/RECONCILIATION.md), [reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/References/reference.py#L112-L127) and [chained-state review](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/CHAINED-STATE-REVIEW.md) distinguish the measured profiles and fresh record from continued operation. The review maps [expansion](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1822-L1948), [admission and AAD](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1979-L2088), [the final transform](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L2101-L2188), [KMAC](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4693-L4719) and [API requirements](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.h#L285-L330) to the earlier exact results. That mapping is manual. This theorem gives no multi-user, cross-profile, retained-state, quantum, compiled-equivalence or side-channel guarantee.

Public GitHub-hosted Ubuntu 24.04 ran Lean 4.37.0 once for this objective. The [qualified toolchain](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) and [RCS-02](https://github.com/QRCS-CORP/QSC/actions/runs/52901501224), [RCS-03](https://github.com/QRCS-CORP/QSC/actions/runs/52905210657) and [RCS-04](https://github.com/QRCS-CORP/QSC/actions/runs/52908692065) evidence were reused. The job compiled 28 shared helpers and 20 new modules. It ran no previous objective exports, shared controls or native tests. It used the pinned Mathlib cache and built the selected import closure. The package revisions matched all twelve pins.

The 25 clauses in `QRCS.RCS.freshSecurity` form one registered objective. The separate type check accepted the full statement. Its logical dependencies are `propext`, `Classical.choice` and `Quot.sound`. All 107 internal checksums and the [artifact 18306384754](https://github.com/QRCS-CORP/QSC/actions/runs/52910716834/artifacts/18306384754) digest verified. A second internal reviewer examined the games, source adapters, scope and assumptions. The [claim record](../claims.json) preserves the proof type, premises, resource formula and limits.

**Archive SHA-256** `1665dfcc8ec74a8cdd58d031e25556f1dd97835ec11f3b051b6fde0f27fe1214`
