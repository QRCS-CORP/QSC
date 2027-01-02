# How QMAC derives its two authentication values

**QSA-LEAN-13 · Shared Keccak security model · QMAC-256**

**QMAC can use the two halves of one cSHAKE256 response in the existing authentication proof.** The new argument identifies exactly where a numerical estimate is needed. Choosing one secret row of an ideal random table adds zero probability loss. Two comparisons involving the sponge still require evidence before QRCS can give a numerical guarantee for the fixed construction.

[Lean 4 reports](README.md) · [QMAC design](QMAC.md) · [Eight statements](#checked-statements) · [Assumptions](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/KeccakSecurity/assumptions.json) · [Evidence review](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/KeccakSecurity/Results/evidence-review.json)

## What a caller must preserve

The 64-byte response is internal to QMAC. The application receives a tag. For each tag, QMAC supplies the 32-byte master key as the data, the 32-byte nonce as the function name and the caller's information as the customization string. The first 32 output bytes supply the field multiplier H. The next 32 supply the mask F. Both values come from one 64-byte response.

Use one uniformly random secret key and a new nonce for each issued tag, even across different customization strings. Check all 32 tag bytes. Count every verification attempt, including repeated requests. The modeled event is the first acceptance of a valid combination that the issuing service did not already supply. An exact replay earns no success in this experiment. Replay prevention is a separate application responsibility.

## What changes in each comparison

In this proof a reader is a mathematical procedure that receives the two derived values and simulates the tag and verification service. It chooses its next input after seeing previous responses. Its internal randomness is fixed for one interaction. The proof compares the probability of the same reader returning true in three experiments.

| Experiment | What supplies the replies | What stays consistent |
|---|---|---|
| Fixed Keccak | The shared 24-round Keccak-f[1600] definition inside the named cSHAKE256 sponge | One master key, the actual byte encoding and the same transition at every block |
| Ideal permutation | A single uniformly chosen permutation of the 200-byte state replaces the fixed transition | Every input block in every call uses that same permutation. The reader sees the sponge replies only. |
| Random table | Each distinct complete input has an independent, uniformly chosen 64-byte reply. | Repeating an input returns exactly the same reply. The reader receives both halves in order. |

**Why the table step is exact.** Imagine one row for each possible master key, with a column for each distinct nonce and customization pair. In the random-table experiment a uniform master selects one complete row. Exchange that row with an independent spare row. Applying the exchange twice restores the original table and the spare row, so it preserves the number of equally likely outcomes. Every event on the reader's random choices and selected row therefore has the same probability as it would with an independent random function. This also covers repeated and adaptive requests.

The proof checks that two different master and public input combinations cannot encode the same sponge message within the admitted length limits. This is a statement about the input bytes. Distinct inputs may still produce equal outputs.

## The conditional forgery guarantee

Let **η** bound the change in acceptance probability from fixed Keccak to the ideal permutation for the permitted secret-key readers. Let **δ** bound the change from the ideal permutation sponge to a random table for arbitrary distinct encoded messages within the request and block limits. These are upper bounds on absolute differences.

| Quantity | Meaning |
|---|---|
| q, v | Maximum numbers of tags issued and verification attempts |
| d | Maximum framed message blocks. For a byte limit n this is ⌊n / 32⌋ + 2. |
| m | Maximum padded 136-byte sponge blocks in one derivation, including the encoded header and final padding |
| η + δ | Sufficient allowance for the joint derivation over the entire interaction |

**Probability of at least one fresh forgery ≤ min(1, η + δ + v × d / 2²⁵⁶).**

The previous QMAC theorem required one estimate for the whole joint derivation. The new proof derives that premise from the two comparisons above. The sum enters the forgery calculation once for the entire interaction. The reader must meet the stated cost limits, including simulation, byte handling and local work. With at most q + v requests, the proof budgets (q + v) × m sponge blocks and (q + v) × d message blocks. The two counts describe different operations.

### Worked example

Suppose the service issues at most 16 tags, checks at most eight submissions and accepts messages up to 64 bytes. With empty customization, the encoded nonce and customization header fills one 136-byte block after alignment. The master and final padding fill a second block. The 64-byte reply fits in the first output block.

| Work counted | Calculation | Upper bound |
|---|---|---:|
| Joint derivations | 16 + 8 | 24 |
| Message processing | 24 × 4 framed blocks | 96 blocks |
| Sponge absorption | 24 × 2 padded blocks | 48 blocks |

The polynomial contribution is 8 × 4 / 2²⁵⁶, or **2⁻²⁵¹**. For this example the full expression still includes η and δ. The example illustrates the accounting and supplies no estimate for either comparison.

## What remains open

- **Fixed permutation.** The proof requires a justified value for η at the full cost of the compiled reader. Knowing the exact byte mapping alone supplies no value for η.
- **Ideal sponge.** A justified value for δ must cover the permitted messages, response lengths, number of calls and padded blocks. Uniformity of a single permutation image does not establish this many-call bound.
- **Scope.** The reader has no direct access to the sampled permutation or its inverse. The result covers a finite classical experiment with one key and full tags. It excludes quantum queries, other correlated interfaces, multiple keys, implementation leakage and truncated tags.

The proof establishes a mathematical implication. The [QMAC function](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c) and [Keccak implementation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c) identify the source baseline. A computational security-bit rating and a proof of equivalence to the C implementation remain separate questions.

## Checked statements

Lean 4.37.0 checked all eight registered statements. Six establish mathematical facts in the declared models. Two derive guarantees under explicit hypotheses.

| Statement and source | Class | Result |
|---|---|---|
| [L13-01](https://github.com/QRCS-CORP/QSC/blob/1dcf814a58867075fc1e07bdf76685fecf142c2b/Assurance/Common/Toolchain/Lean4/KeccakSecurity/PermutationLaw.lean) | Exact | A single ideal permutation is reversible. For any one fixed input, each possible state has the same chance of being its image. |
| [L13-02](https://github.com/QRCS-CORP/QSC/blob/1dcf814a58867075fc1e07bdf76685fecf142c2b/Assurance/Common/Toolchain/Lean4/KeccakSecurity/SpongeAddress.lean) | Exact | Different master keys or public labels produce distinct encoded input messages. The proof also counts the padded blocks. |
| [L13-03](https://github.com/QRCS-CORP/QSC/blob/1dcf814a58867075fc1e07bdf76685fecf142c2b/Assurance/Common/Toolchain/Lean4/KeccakSecurity/SpongeAddress.lean) | Exact | The fixed sponge returns the same two 32-byte values as the integrated QMAC model. |
| [L13-04](https://github.com/QRCS-CORP/QSC/blob/1dcf814a58867075fc1e07bdf76685fecf142c2b/Assurance/Common/Toolchain/Lean4/KeccakSecurity/KeySlice.lean) | Exact | Selecting one row in an ideal random table preserves the probability of every event involving the reader’s randomness and that row. |
| [L13-05](https://github.com/QRCS-CORP/QSC/blob/1dcf814a58867075fc1e07bdf76685fecf142c2b/Assurance/Common/Toolchain/Lean4/KeccakSecurity/KeyReduction.lean) | Exact | Adding the same master to each request preserves the observed replies and respects the padded block budget. |
| [L13-06](https://github.com/QRCS-CORP/QSC/blob/1dcf814a58867075fc1e07bdf76685fecf142c2b/Assurance/Common/Toolchain/Lean4/KeccakSecurity/KeyReduction.lean) | Exact | The new experiments reproduce the starting and ending probabilities of the earlier QMAC comparison exactly. |
| [L13-07](https://github.com/QRCS-CORP/QSC/blob/1dcf814a58867075fc1e07bdf76685fecf142c2b/Assurance/Common/Toolchain/Lean4/KeccakSecurity/KeyReduction.lean) | Conditional | If η and δ cover the stated experiments, their sum bounds the difference for the complete joint derivation. |
| [L13-08](https://github.com/QRCS-CORP/QSC/blob/1dcf814a58867075fc1e07bdf76685fecf142c2b/Assurance/Common/Toolchain/Lean4/KeccakSecurity/KeyReduction.lean) | Conditional | Under those assumptions, the probability of a first fresh forgery satisfies the displayed bound and any threshold it meets. |

## Verification and retention

QRCS ran the checks on the public QSC Ubuntu 24.04 x86-64 runner at [revision 1dcf814a](https://github.com/QRCS-CORP/QSC/commit/1dcf814a58867075fc1e07bdf76685fecf142c2b). The [registered plan](https://github.com/QRCS-CORP/QSC/blob/1dcf814a58867075fc1e07bdf76685fecf142c2b/Assurance/Common/Toolchain/Lean4/KeccakSecurity/plan.json) pins the eight propositions and 23 retained inputs. The job rebuilt 52 dependency modules and four new model modules. Each new declaration has its own type and logical dependency report. No earlier export verifier or toolchain qualification control ran again.

| Run | Outcome | Original archive | Verified member hashes |
|---|---|---|---:|
| [53212452594](https://github.com/QRCS-CORP/QSC/actions/runs/53212452594) | Failure | [18430486788](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/KeccakSecurity/Results/QSA-LEAN-13_18430486788.zip) | 75 |
| [53212751913](https://github.com/QRCS-CORP/QSC/actions/runs/53212751913) | Failure | [18430492009](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/KeccakSecurity/Results/QSA-LEAN-13_18430492009.zip) | 77 |
| [53213054938](https://github.com/QRCS-CORP/QSC/actions/runs/53213054938) | Success | [18431580569](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/KeccakSecurity/Results/QSA-LEAN-13_18431580569.zip) | 88 |

The first build stopped on three proof-local declarations that Lean's style checker rejected. The second stopped on a deprecated conditional rewrite name in the table exchange proof. Both builds ended before the first export check. The corrections kept the registered theorem types and assumptions unchanged. Only the successful verification records count toward acceptance.

The internal evidence review matched the run, job, commit, toolchain, archive digest, member checksums and registered theorem types. The accepted declarations depend only on the permitted logical foundations. The checks preserve the original QMAC and Keccak evidence.

[Review and member digests](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/KeccakSecurity/Results/evidence-review.json) · [Archive checksums](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/KeccakSecurity/Results/SHA256SUMS) · [Qualified toolchain](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Results/qualification-review.json) · [Prior integration](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/README.md)

## Reading the result alongside the native evidence

This group contains six exact statements and two conditional statements. The QMAC implementation measurements use a separate native campaign. See the [declaration and run index](Evidence.md#keccak-security-and-qmac-derivation) and the [implementation catalogue](../README.md#component-reports). The counts above cover the mathematical review only.
