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

import ScbTrace
import ScbWorld

/-!
QSA-LEAN-14. One state permutation is drawn before any SCB call and
held for the complete interaction. A pairing must preserve both full
marginal distributions. It is not allowed to pick only favorable tapes.
-/

set_option autoImplicit false
set_option exponentiation.threshold 1024
set_option maxHeartbeats 1200000
namespace QRCS.ScbSecurity
open QRCS.SCB QRCS.SCB.Ideal QRCS.SCB.Model
open QRCS.Quantitative (Environment)
open QRCS.KeccakSecurity (asOracle)
open QRCS.QMAC.Auth (prob count count_mono count_union)
noncomputable section

abbrev Draw := QRCS.KeccakSecurity.Ideal
abbrev Sample := Draw × Strategy × Bytes
abbrev Reference := Tape × List Bytes

/-- Uniform indices preserve multiplicities in the strategy list. -/
abbrev Indices (d : Config) (coins : List Strategy) (g : Bool) :=
  Draw × Fin coins.length × Fin (words (Quant.drawWidth d g)).length

def permMass (d : Config) (coins : List Strategy) (g : Bool) (f : Sample → Bool) : ℚ :=
  prob (fun z : Indices d coins g =>
    f (z.1, coins.get z.2.1, (words (Quant.drawWidth d g)).get z.2.2) = true)

def referenceMass (d : Config) (coins : List Strategy) (f : Reference → Bool) : ℚ :=
  (hits (tapes d coins) (hidden d) (fun t xs => f (t, xs)) : ℚ) / Quant.mass d coins

/-- The finite sample counts one full permutation per interaction. The
other two independent coordinates select coins and a seed or challenge. -/
theorem sampleLaw :
    ∀ (d : Config) (coins : List Strategy) (g : Bool), 0 < coins.length →
      Nat.card (Indices d coins g) =
        Nat.card Draw * (coins.length * 256 ^ Quant.drawWidth d g) ∧
      0 < Nat.card (Indices d coins g) ∧
      (∀ x y : Lanes, prob (fun π : Draw => asOracle π 24 x = y) =
        1 / (Nat.card Lanes : ℚ)) := by
  intro d coins g hc
  let : Finite Draw := Finite.of_injective (fun π : Draw => fun x => π x) (by
    intro π σ h
    exact Equiv.ext (fun x => congrFun h x))
  let : Nonempty Draw := ⟨Equiv.refl Lanes⟩
  have eq : Nat.card (Indices d coins g) =
      Nat.card Draw * (coins.length * 256 ^ Quant.drawWidth d g) := by
    unfold Indices
    rw [Nat.card_prod, Nat.card_prod, Nat.card_fin, Nat.card_fin, words_length]
  refine ⟨eq, ?_, QRCS.KeccakSecurity.permutationLaw.2.2⟩
  rw [eq]
  exact Nat.mul_pos Nat.card_pos (Nat.mul_pos hc (Nat.pow_pos (by decide)))

/-- True runs generation and false supplies an independent output string.
Both modes expose the same public interface under the chosen draw. -/
def challenge (d : Config) (g : Bool) (z : Sample) : Bytes :=
  if g then (Quant.release (world (asOracle z.1)) d z.2.2).output else z.2.2

def permView (d : Config) (g : Bool) (z : Sample) : View :=
  Quant.observe (world (asOracle z.1)) d z.2.1 (challenge d g z)

def priorRelease (d : Config) (g : Bool) (z : Reference) : Release :=
  if g then seeded d z.1.challenge z.1.trailer z.1.fills z.2
  else ⟨emptyTable, z.1.challenge.take d.n⟩

def priorView (d : Config) (g : Bool) (z : Reference) : View :=
  if g then realView d z.1 z.2 else idealView d z.1

/-- Agreement is a property of the inputs and the delivered bytes.
Neither endpoint's verdict is part of this definition. -/
def Sync (d : Config) (g : Bool) (l : Sample) (r : Reference) : Prop :=
  l.2.1 = r.1.strategy ∧ challenge d g l = (priorRelease d g r).output ∧
  r.1.replies.length = d.q ∧
  Agrees d (world (asOracle l.1)) (priorRelease d g r).table d.budget r.1.replies
    (r.1.strategy (priorRelease d g r).output)

/-- Successful synchronization preserves both the trace and the decision
for each challenge source. The reference probability uses the SCB-05 tapes. -/
theorem synchronized :
    ∀ (d : Config) (g : Bool) (coins : List Strategy),
      (∀ (l : Sample) (r : Reference), Sync d g l r → permView d g l = priorView d g r) ∧
      referenceMass d coins (fun r => (priorView d g r).verdict) =
        Quant.referenceProb d coins g := by
  intro d g coins
  constructor
  · intro l r h
    obtain ⟨strategy, output, size, replies⟩ := h
    have eq := sameView d (world (asOracle l.1)) (priorRelease d g r).table d.budget
      r.1.replies (r.1.strategy (priorRelease d g r).output) replies
    rw [size] at eq
    unfold permView Quant.observe
    rw [strategy, output, eq]
    cases g <;> rfl
  · cases g <;> rfl

/-- A finite coupling. Preserving every predicate rules out matching
only a single acceptance statistic. -/
structure Pairing (d : Config) (coins : List Strategy) (g : Bool) where
  n : Nat
  positive : 0 < n
  left : Fin n → Sample
  right : Fin n → Reference
  leftLaw : ∀ f : Sample → Bool,
    prob (fun i : Fin n => f (left i) = true) = permMass d coins g f
  rightLaw : ∀ f : Reference → Bool,
    prob (fun i : Fin n => f (right i) = true) = referenceMass d coins f

def missed {d : Config} {coins : List Strategy} {g : Bool} (w : Pairing d coins g) : ℚ :=
  prob (fun i : Fin w.n => ¬Sync d g (w.left i) (w.right i))

def permProb (d : Config) (coins : List Strategy) (g : Bool) : ℚ :=
  permMass d coins g (fun z => (permView d g z).verdict)

private theorem oneWay {A : Type} [Finite A] (p q bad : A → Prop)
    (h : ∀ i, ¬bad i → p i → q i) : prob p ≤ prob q + prob bad := by
  have incl : count p ≤ count (fun i => q i ∨ bad i) := by
    apply count_mono
    intro i hi
    by_cases hb : bad i
    · exact Or.inr hb
    · exact Or.inl (h i hb hi)
  have bound := incl.trans (count_union q bad)
  unfold prob
  rw [← add_div]
  apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
  rw [← Nat.cast_add]
  exact Nat.cast_le.mpr bound

/-- For any exact coupling the difference in acceptance probabilities
cannot exceed its failure to synchronize. No independence across calls
and no numerical estimate of the mismatch probability are required. -/
theorem couplingLaw :
    ∀ (d : Config) (coins : List Strategy) (g : Bool) (w : Pairing d coins g),
      |permProb d coins g - Quant.referenceProb d coins g| ≤ missed w := by
  intro d coins g w
  have bridge := synchronized d g coins
  unfold permProb
  rw [← bridge.2, ← w.leftLaw, ← w.rightLaw]
  let p := fun i : Fin w.n => (permView d g (w.left i)).verdict = true
  let q := fun i : Fin w.n => (priorView d g (w.right i)).verdict = true
  let bad := fun i : Fin w.n => ¬Sync d g (w.left i) (w.right i)
  have agree : ∀ i, ¬bad i → (p i ↔ q i) := by
    intro i h
    have eq := bridge.1 (w.left i) (w.right i) (not_not.mp h)
    unfold p q
    rw [eq]
  have h₁ := oneWay p q bad (fun i h => (agree i h).mp)
  have h₂ := oneWay q p bad (fun i h => (agree i h).mpr)
  change |prob p - prob q| ≤ prob bad
  apply abs_le.mpr
  constructor <;> linarith

end
end QRCS.ScbSecurity
