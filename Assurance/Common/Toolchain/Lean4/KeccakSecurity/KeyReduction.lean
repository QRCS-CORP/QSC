/-
/* 2020-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */
-/

import SpongeAddress
import KeySlice
import QmacGuarantee

/-!
QSA-LEAN-13. Factor the external joint-row premise through the shared
permutation experiment. All experiments use one fixed tape per reader.
One samples the actual secret with the fixed permutation, another samples
a single permutation for every padded input block, and the final experiment
samples a consistent pair of 32-byte words for every distinct message.
-/

set_option autoImplicit false
set_option exponentiation.threshold 1024
set_option maxHeartbeats 1200000
namespace QRCS.KeccakSecurity
open QRCS.QMAC QRCS.QMAC.Auth QRCS.QMAC.Quant
open QRCS.Quantitative QRCS.Integration.Qmac
noncomputable section

variable {I C J : Type}

/-- Label every adaptive request with a single master. No new reader
choice is made at a repeated request or at the next verification. -/
def route (k : Block) : Reader I → Reader (Block × I)
  | .stop b => .stop b
  | .ask i n cont => .ask (k, i) n (fun z => route k (cont z))

def compileReader (s : C → Reader I) (z : C × Block) : Reader (Block × I) :=
  route z.2 (s z.1)

/-- Bound the total number of padded blocks along every response path.
Each query gets its own final padding. Repeated queries are charged again. -/
inductive Metered (x : J → Bytes) : ℕ → ℕ → Reader J → Prop where
  | stop {r w : ℕ} {b : Bool} : Metered x r w (.stop b)
  | ask {r w cap n : ℕ} {j : J} {cont : Reply → Reader J}
      (cost : blocks136 (x j) + w ≤ cap) (branches : ∀ z, Metered x r w (cont z)) :
      Metered x (r + 1) cap (.ask j n cont)

private theorem observeRoute (k : Block) (T : Block × I → Reply) (s : Reader I) :
    observe T (route k s) = observe (fun i => T (k, i)) s := by
  induction s with
  | stop b => rfl
  | ask i n cont ih =>
    rw [route, observe, observe]
    exact ih _

private theorem paid (u : Inputs I) (m : ℕ)
    (limit : ∀ i, (QRCS.SP800185.header 136 (u i).1.val (u i).2).length / 136 + 1 ≤ m)
    (ok : fits u) (k : Block) {r b : ℕ} {s : Reader I} (h : Charged r b s) :
    Metered (addressBytes u) r (r * m) (route k s) := by
  induction h with
  | stop => exact .stop
  | @ask r b n cap i cont cost branches ih =>
    rw [route]
    refine .ask (w := r * m) ?_ ih
    rw [(addressLaw u ok).2.1 k i, Nat.succ_mul, Nat.add_comm (r * m)]
    exact Nat.add_le_add_right (limit i) _

/-- Padded block count and equality of every adaptive observation. -/
theorem routingLaw :
    ∀ {I : Type} (u : Inputs I) (k : Block) (m r b : ℕ) (s : Reader I),
      fits u →
      (∀ i, (QRCS.SP800185.header 136 (u i).1.val (u i).2).length / 136 + 1 ≤ m) →
      Charged r b s →
      Metered (addressBytes u) r (r * m) (route k s) ∧
      (∀ T : Block × I → Reply, observe T (route k s) = observe (fun i => T (k, i)) s) := by
  intro I u k m r b s ok lim cost
  exact ⟨paid u m lim ok k cost, fun T => observeRoute k T s⟩

/-- Fixed transition for the whole experiment. -/
def fixedGame (x : J → Bytes) (s : C → Reader J) : ℚ :=
  prob (fun c : C => observe (fun j => spongePair QRCS.Keccak.fixed (x j)) (s c) = true)

/-- One uniform permutation for all inputs. The reader sees sponge
responses only. It has no direct access to the sampled permutation. -/
def permGame (x : J → Bytes) (s : C → Reader J) : ℚ :=
  prob (fun z : C × Ideal =>
    observe (fun j => spongePair (asOracle z.2) (x j)) (s z.1) = true)

/-- One independent uniform response per index, with replacement across
different indices and exact repetition within each index. -/
def tableGame (s : C → Reader J) : ℚ :=
  prob (fun z : C × (J → Reply) => observe z.2 (s z.1) = true)

private theorem fixedMatch (E : Environment) (u : Inputs I) (s : C → Reader I) :
    fixedGame (addressBytes u) (compileReader s) =
      prob (fun z : C × Word 32 =>
        observe (rowTable (rows E) u z.2) (s z.1) = true) := by
  have h := transport (Equiv.prodCongr (Equiv.refl C) words32)
    (fun z : C × Word 32 => observe (rowTable (rows E) u z.2) (s z.1) = true)
  change prob (fun z : C × Block =>
    observe (rowTable (rows E) u (writeWord z.2)) (s z.1) = true) = _ at h
  rw [← h]
  unfold fixedGame
  apply congrArg prob
  funext z
  rw [compileReader, observeRoute]
  have matchRows : (fun i => spongePair QRCS.Keccak.fixed (addressBytes u (z.2, i))) =
      rowTable (rows E) u (writeWord z.2) := funext (fixedTable E u z.2)
  rw [matchRows]

private theorem tableMatch [Finite I] [Finite C] (s : C → Reader I) :
    tableGame (compileReader s) = tableGame s := by
  letI : Finite Reply := Finite.of_injective replies.symm replies.symm.injective
  letI : Nonempty Reply := ⟨replies (default, default)⟩
  have h := sliceLaw (K := Block) (fun (c : C) (T : I → Reply) => observe T (s c) = true)
  unfold tableGame
  rw [← h]
  apply congrArg prob
  funext z
  rw [compileReader, observeRoute]

/-- Neither change of representation incurs a probability loss. In the
table experiment the public reader never sees rows under a different key. -/
theorem endpointLaw :
    ∀ {I C : Type} [Finite I] [Finite C] (E : Environment) (u : Inputs I)
      (s : C → Reader I),
      tableGame (compileReader s) = tableGame s ∧
      rowGap (rows E) u s =
        |fixedGame (addressBytes u) (compileReader s) - tableGame (compileReader s)| := by
  intro I C _ _ E u s
  refine ⟨tableMatch s, ?_⟩
  rw [fixedMatch E, tableMatch]
  rfl

/-- Generic ideal-model premise over arbitrary finite injective public
message sets and metered adaptive readers. It mentions no key or QMAC tag. -/
def SpongeEstimate (r w : ℕ) (δ : ℚ) : Prop :=
  0 ≤ δ ∧ ∀ {J T : Type} [Finite J] [Finite T] [Nonempty T]
    (x : J → Bytes) (s : T → Reader J),
    Function.Injective x → (∀ c, Metered x r w (s c)) →
      |permGame x s - tableGame s| ≤ δ

/-- Concrete computational premise. The observer receives only the
secret-indexed responses, with the original simulation costs charged. -/
def FixedEstimate (u : Inputs I) (ok : (C → Reader I) → Prop)
    (r b m : ℕ) (η : ℚ) : Prop :=
  0 ≤ η ∧ ∀ s, ok s → (∀ c, Charged r b (s c)) →
    (∀ z, Metered (addressBytes u) r (r * m) (compileReader s z)) →
    |fixedGame (addressBytes u) (compileReader s) -
      permGame (addressBytes u) (compileReader s)| ≤ η

private theorem combine (x y z a b : ℚ) (hx : |x - y| ≤ a) (hy : |y - z| ≤ b) :
    |x - z| ≤ a + b := by
  have h := abs_le.mp hx
  have g := abs_le.mp hy
  apply abs_le.mpr
  constructor <;> linarith [h.1, h.2, g.1, g.2]

/-- Derive the prior joint-row assumption using the two comparisons. -/
theorem jointSecurity :
    ∀ {I C : Type} [Finite I] [Finite C] [Nonempty C]
      (E : Environment) (u : Inputs I) (ok : (C → Reader I) → Prop)
      (r b m : ℕ) (η δ : ℚ),
      fits u →
      (∀ i, (QRCS.SP800185.header 136 (u i).1.val (u i).2).length / 136 + 1 ≤ m) →
      FixedEstimate u ok r b m η → SpongeEstimate r (r * m) δ →
      RowPRF (rows E) u ok r b (η + δ) := by
  intro I C _ _ _ E u ok r b m η δ good lim f g
  refine ⟨add_nonneg f.1 g.1, ?_⟩
  intro s hs charged
  have cost : ∀ z, Metered (addressBytes u) r (r * m) (compileReader s z) :=
    fun z => paid u m lim good z.2 (charged z.1)
  rw [(endpointLaw E u s).2]
  exact combine _ _ _ _ _ (f.2 s hs charged cost)
    (g.2 (addressBytes u) (compileReader s) (addressLaw u good).1 cost)

/-- Full first-fresh-acceptance bound at the concrete shared cSHAKE row.
The old joint PRF hypothesis is now a conclusion of the preceding proof. -/
theorem authenticationBound :
    ∀ {I C : Type} [Finite I] [Finite C] [Nonempty C] {d q v : ℕ}
      (E : Environment) (u : Inputs I) (a : C → Plan I d)
      (r : Prices) (t b m : ℕ) (allow : ℕ → (C → Reader I) → Prop) (η δ : ℚ),
      fits u →
      (∀ i, (QRCS.SP800185.header 136 (u i).1.val (u i).2).length / 136 + 1 ≤ m) →
      (∀ c, QRCS.QMAC.Auth.Budget q v (a c)) →
      allow (work r (usage q v d t b).limit) (liftTest (reduction u a)) →
      FixedEstimate u (allow (work r (usage q v d t b).limit))
        (q + v) ((q + v) * d) m η →
      SpongeEstimate (q + v) ((q + v) * m) δ →
      (∀ z, Metered (addressBytes u) (q + v) ((q + v) * m)
        (compileReader (liftTest (reduction u a)) z)) ∧
      real (derivePair (rows E)) u a ≤ min 1 (η + δ + (v : ℚ) * d / 2 ^ 256) ∧
      (∀ k : ℕ, (η + δ + (v : ℚ) * d / 2 ^ 256) * 2 ^ k ≤ 1 →
        real (derivePair (rows E)) u a ≤ 1 / 2 ^ k) := by
  intro I C _ _ _ d q v E u a r t b m allow η δ good lim budget member f g
  have prf := jointSecurity E u _ _ _ _ _ _ good lim f g
  have h := QRCS.QMAC.Quant.authentication (rows E) u a r t b allow (η + δ) budget member prf
  exact ⟨fun z => paid u m lim good z.2 (h.1 z.1), h.2.2.2.2.1, h.2.2.2.2.2.1⟩

end
end QRCS.KeccakSecurity
