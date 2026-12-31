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

import FreshAuth
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.BigOperators.Group.Finset

/-! RCS-05. Finite counts for the ideal fresh-context full-tag function. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Fresh
noncomputable section

variable {I T : Type}

/-- A response branch only constrains table entries already observed. -/
private def Stable (seen : List I) (C : (I → T) → Prop) : Prop :=
  ∀ i, i ∉ seen → ∀ F t, C F → C (Function.update F i t)

/-- Fixing the next response preserves freedom at every undisclosed input,
including when the same response is requested more than once. -/
private theorem reveal {seen : List I} {C : (I → T) → Prop} (h : Stable seen C)
    (i : I) (t : T) : Stable (i :: seen) (fun F => C F ∧ F i = t) := by
  intro j hj F u hf
  have hi : i ≠ j := by rintro rfl; exact hj List.mem_cons_self
  have hs : j ∉ seen := fun hmem => hj (List.mem_cons_of_mem _ hmem)
  exact ⟨h j hs F u hf.1, (Function.update_of_ne hi _ _).trans hf.2⟩

/-- Decompose every consistent table into one with the guessed value at i
and the original value there. This proves an exact single-guess count. -/
private theorem fresh_fiber {seen : List I} {C : (I → T) → Prop} (h : Stable seen C)
    (i : I) (t : T) (fresh : i ∉ seen) :
    count (fun F => C F ∧ F i = t) * Nat.card T = count C := by
  let e : ({F : I → T // C F ∧ F i = t} × T) ≃ {F : I → T // C F} :=
    { toFun := fun x =>
        ⟨Function.update x.1.val i x.2, h i fresh _ x.2 x.1.property.1⟩
      invFun := fun y =>
        (⟨Function.update y.val i t, h i fresh _ t y.property, Function.update_self ..⟩, y.val i)
      left_inv := by
        rintro ⟨⟨F, _, ht⟩, u⟩
        apply Prod.ext
        · apply Subtype.ext
          change Function.update (Function.update F i u) i t = F
          rw [Function.update_idem, ← ht, Function.update_eq_self]
        · exact Function.update_self ..
      right_inv := by
        intro y
        apply Subtype.ext
        change Function.update (Function.update y.val i t) i (y.val i) = y.val
        rw [Function.update_idem, Function.update_eq_self] }
  exact (Nat.card_prod _ _).symm.trans (Nat.card_congr e)

private theorem branch_count {A : Type} [Finite A] [Fintype T] (p : A → Prop) (f : A → T) :
    count p = ∑ t : T, count (fun x => p x ∧ f x = t) := by
  let e : {x : A // p x} ≃ (Σ t, {x : A // p x ∧ f x = t}) :=
    { toFun := fun x => ⟨f x.val, x.val, x.property, rfl⟩
      invFun := fun y => ⟨y.2.val, y.2.property.1⟩
      left_inv := fun _ => rfl
      right_inv := by rintro ⟨t, x, hx, rfl⟩; rfl }
  exact (Nat.card_congr e).trans Nat.card_sigma

private theorem union_le {A : Type} [Finite A] (p q : A → Prop) :
    count (fun x => p x ∨ q x) ≤ count p + count q := by
  have h := Set.ncard_union_add_ncard_inter {x | p x} {x | q x}
  exact (Nat.le_add_right _ _).trans_eq h

/-- At each disclosure, partition by the actual answer. At each guess,
bound a possible match together with all later matches on the rejection path.
No conditioning on a sequence of failed guesses or independence of guesses
is needed. -/
private theorem adaptive_count [Finite I] [Finite T] (v : ℕ) (a : Audit I T)
    (cap : Attempts v a) (seen : List I) (C : (I → T) → Prop) (hc : Stable seen C) :
    count (fun F => C F ∧ hit F seen a) * Nat.card T ≤ count C * v := by
  induction a generalizing v seen C with
  | stop =>
    have h : count (fun _ : I → T => False) = 0 := Set.ncard_empty _
    simp only [hit, and_false, h, zero_mul, Nat.zero_le]
  | issue i next ih =>
    let : Fintype T := Fintype.ofFinite _
    rw [branch_count _ (fun F => F i), branch_count C (fun F => F i),
      Finset.sum_mul, Finset.sum_mul]
    apply Finset.sum_le_sum
    intro t _
    have eq :
        (fun F => (C F ∧ hit F seen (.issue i next)) ∧ F i = t) =
        (fun F => (C F ∧ F i = t) ∧ hit F (i :: seen) (next t)) := by
      funext F
      by_cases ht : F i = t <;> simp [hit, ht]
    rw [eq]
    exact ih t v (cap t) _ _ (reveal hc i t)
  | guess i t next ih =>
    rw [Attempts] at cap
    have later := ih (v - 1) cap.2 seen C hc
    by_cases fresh : i ∉ seen
    · have eq :
          (fun F => C F ∧ hit F seen (.guess i t next)) =
          (fun F => (C F ∧ F i = t) ∨ (C F ∧ hit F seen next)) := by
        funext F
        simp [hit, fresh, and_or_left]
      rw [eq]
      refine (Nat.mul_le_mul_right _ (union_le _ _)).trans ?_
      rw [Nat.add_mul, fresh_fiber hc i t fresh]
      calc
        _ ≤ count C + count C * (v - 1) := Nat.add_le_add_left later _
        _ = count C * v := by
          rw [add_comm, ← Nat.mul_succ, show (v - 1).succ = v by omega]
    · simp only [hit, fresh, false_and, false_or]
      exact later.trans (Nat.mul_le_mul_left _ (Nat.sub_le _ _))

/-- A uniform consistent full-tag function gives first fresh acceptance
probability at most the number of guesses divided by the tag alphabet size. -/
theorem ideal_auth {I T : Type} [Finite I] [Finite T] [Nonempty T] (v : ℕ)
    (a : Audit I T) (cap : Attempts v a) :
    prob (fun F : I → T => hit F [] a) ≤ (v : ℚ) / Nat.card T := by
  have all : count (fun _ : I → T => True) = Nat.card (I → T) := Set.ncard_univ _
  have h := adaptive_count v a cap [] (fun _ => True) (by unfold Stable; intros; trivial)
  simp only [all, true_and] at h
  unfold prob
  apply (div_le_div_iff₀ (Nat.cast_pos.mpr Nat.card_pos) (Nat.cast_pos.mpr Nat.card_pos)).mpr
  rw [mul_comm (v : ℚ), ← Nat.cast_mul, ← Nat.cast_mul, Nat.cast_le]
  exact h

end
end QRCS.RCS.Fresh
