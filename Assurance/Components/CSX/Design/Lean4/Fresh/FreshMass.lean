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

import FreshBase
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.BigOperators.Group.Finset

/-! CSX-05. Exact event probabilities and averages over independent finite tapes. -/
set_option autoImplicit false
namespace QRCS.CSX.Fresh
noncomputable section

/-- A normalized finite count is a probability in the unit interval. -/
theorem prob_range {A : Type} [Finite A] (p : A → Prop) : 0 ≤ prob p ∧ prob p ≤ 1 := by
  have h : count p ≤ Nat.card A := Set.ncard_le_card {x | p x}
  exact ⟨div_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _),
    div_le_one_of_le₀ (Nat.cast_le.mpr h) (Nat.cast_nonneg _)⟩

/-- Every outcome belongs to the event or its complement. -/
theorem prob_not {A : Type} [Finite A] [Nonempty A] (p : A → Prop) :
    prob (fun x => ¬p x) = 1 - prob p := by
  have h : count (fun x => ¬p x) + count p = Nat.card A :=
    Set.ncard_compl_add_ncard {x | p x}
  have pos : 0 < (Nat.card A : ℚ) := Nat.cast_pos.mpr Nat.card_pos
  rw [eq_sub_iff_add_eq, prob, prob, ← add_div, ← Nat.cast_add, h, div_self pos.ne']

private theorem one_side {A : Type} [Finite A] (p q bad : A → Prop)
    (h : ∀ x, ¬bad x → (p x ↔ q x)) : prob p ≤ prob q + prob bad := by
  have cover : {x | p x} ⊆ {x | q x} ∪ {x | bad x} := by
    intro x hx
    by_cases hb : bad x
    · exact Or.inr hb
    · exact Or.inl ((h x hb).mp hx)
  have counts : count p ≤ count q + count bad := by
    refine (Set.ncard_le_ncard cover).trans ?_
    exact (Nat.le_add_right _ _).trans_eq
      (Set.ncard_union_add_ncard_inter {x | q x} {x | bad x})
  rw [prob, prob, prob, ← add_div, ← Nat.cast_add]
  exact div_le_div_of_nonneg_right (Nat.cast_le.mpr counts) (Nat.cast_nonneg _)

/-- The difference of two event probabilities on the same tape is bounded
by the probability of any event covering all disagreements. -/
theorem prob_couple {A : Type} [Finite A] (p q bad : A → Prop)
    (h : ∀ x, ¬bad x → (p x ↔ q x)) : |prob p - prob q| ≤ prob bad := by
  have left := one_side p q bad h
  have right := one_side q p bad (fun x hx => (h x hx).symm)
  exact abs_le.mpr ⟨by linarith, by linarith⟩

/-- Uniform average with each tape assigned equal weight. -/
def avg {C : Type} [Finite C] (f : C → ℚ) : ℚ :=
  letI := Fintype.ofFinite C
  (∑ c : C, f c) / Nat.card C

theorem avg_mono {C : Type} [Finite C] (f g : C → ℚ) (h : ∀ c, f c ≤ g c) :
    avg f ≤ avg g :=
  div_le_div_of_nonneg_right (Finset.sum_le_sum (fun c _ => h c)) (Nat.cast_nonneg _)

theorem avg_const (C : Type) [Finite C] [Nonempty C] (x : ℚ) :
    avg (fun _ : C => x) = x := by
  let : Fintype C := Fintype.ofFinite C
  have pos : 0 < (Nat.card C : ℚ) := Nat.cast_pos.mpr Nat.card_pos
  change (∑ _ : C, x) / Nat.card C = x
  rw [Finset.sum_const, Finset.card_univ, nsmul_eq_mul, ← Nat.card_eq_fintype_card,
    mul_comm, mul_div_cancel_right₀ _ pos.ne']

private theorem avg_sub {C : Type} [Finite C] (f g : C → ℚ) :
    avg (fun c => f c - g c) = avg f - avg g := by
  let : Fintype C := Fintype.ofFinite C
  change (∑ c : C, (f c - g c)) / Nat.card C =
    (∑ c : C, f c) / Nat.card C - (∑ c : C, g c) / Nat.card C
  rw [Finset.sum_sub_distrib, sub_div]

/-- Average the two one-sided inequalities on the same random tape. -/
theorem avg_couple {C : Type} [Finite C] (f g h : C → ℚ)
    (b : ∀ c, |f c - g c| ≤ h c) : |avg f - avg g| ≤ avg h := by
  have right := avg_mono (fun c => f c - g c) h (fun c => (abs_le.mp (b c)).2)
  have left := avg_mono (fun c => g c - f c) h (fun c => by
    have lo := (abs_le.mp (b c)).1
    linarith)
  rw [avg_sub] at left right
  exact abs_le.mpr ⟨by linarith, right⟩

theorem avg_gap {C : Type} [Finite C] [Nonempty C] (f g : C → ℚ) (d : ℚ)
    (h : ∀ c, |f c - g c| ≤ d) : |avg f - avg g| ≤ d := by
  exact (avg_couple f g (fun _ => d) h).trans_eq (avg_const C d)

theorem avg_bound {C : Type} [Finite C] [Nonempty C] (f : C → ℚ) (d : ℚ)
    (h : ∀ c, f c ≤ d) : avg f ≤ d :=
  (avg_mono f (fun _ => d) h).trans_eq (avg_const C d)

end
end QRCS.CSX.Fresh
