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

/-! RCS-05. Switching from a uniformly ordered injection to independent
256-bit pads. The comparison holds for every observation of the tape. -/

set_option autoImplicit false
namespace QRCS.RCS.Fresh
noncomputable section

private theorem embedding_count (B : Type) [Fintype B] (n : ℕ) :
    Fintype.card (Fin n ↪ B) = (Fintype.card B).descFactorial n := by
  classical
  induction n with
  | zero =>
    rw [Nat.descFactorial_zero, Fintype.card_eq_one_iff]
    exact ⟨Function.Embedding.ofIsEmpty, fun x => DFunLike.ext _ _ isEmptyElim⟩
  | succ n ih =>
    let e : Fin (n + 1) ≃ Option (Fin n) := Fintype.equivOfCardEq (by simp)
    rw [Fintype.card_congr (Equiv.embeddingCongr e (Equiv.refl B)),
      Fintype.card_congr (Function.Embedding.optionEmbeddingEquiv (Fin n) B),
      Fintype.card_sigma, Nat.descFactorial_succ]
    simp only [Fintype.card_compl_set, Fintype.card_range, Fintype.card_fin,
      Finset.sum_const, Finset.card_univ, Nat.nsmul_eq_mul, ih, mul_comm]

/-- A uniform injection is sampling without replacement in the order of requests. -/
theorem injection_count (B : Type) [Finite B] (n : ℕ) :
    Nat.card {f : Fin n → B // Function.Injective f} = (Nat.card B).descFactorial n := by
  classical
  let := Fintype.ofFinite B
  let e : {f : Fin n → B // Function.Injective f} ≃ (Fin n ↪ B) :=
    { toFun := fun x => ⟨x.1, x.2⟩
      invFun := fun x => ⟨x, x.injective⟩
      left_inv := fun _ => rfl
      right_inv := fun _ => rfl }
  rw [Nat.card_congr e, Nat.card_eq_fintype_card, Nat.card_eq_fintype_card, embedding_count]

/-- At step n the extra mass of duplicate tapes is at most n / N. -/
private theorem collision_loss (N : ℕ) (hp : 0 < N) (n : ℕ) (h : n ≤ N) :
    1 - (N.descFactorial n : ℚ) / (N : ℚ)^n ≤
      (n : ℚ) * ((n - 1 : ℕ) : ℚ) / (2 * (N : ℚ)) := by
  have pos : (0 : ℚ) < N := Nat.cast_pos.mpr hp
  induction n with
  | zero => simp
  | succ n ih =>
    have hn : n ≤ N := by omega
    have small : (N.descFactorial n : ℚ) / (N : ℚ)^n ≤ 1 := by
      apply div_le_one_of_le₀ _ (pow_nonneg pos.le _)
      rw [← Nat.cast_pow]
      exact Nat.cast_le.mpr (Nat.descFactorial_le_pow _ _)
    have nn : (0 : ℚ) ≤ n := Nat.cast_nonneg _
    have bound := mul_le_mul_of_nonneg_left small (div_nonneg nn pos.le)
    have pair : (n : ℚ) * ((n - 1 : ℕ) : ℚ) + 2 * n = ((n : ℚ) + 1) * n := by
      cases n with
      | zero => simp
      | succ n => rw [Nat.succ_sub_one, Nat.cast_succ]; ring
    rw [Nat.descFactorial_succ, Nat.cast_mul, Nat.cast_sub hn, pow_succ,
      Nat.succ_sub_one, Nat.cast_succ, ← pair]
    calc
      _ = (1 - (N.descFactorial n : ℚ) / (N : ℚ)^n) +
          ((n : ℚ) / N) * ((N.descFactorial n : ℚ) / (N : ℚ)^n) := by
        field_simp
        ring
      _ ≤ _ := by
        rw [add_div]
        apply add_le_add (ih hn)
        rw [mul_one] at bound
        rw [mul_div_mul_left _ _ (by norm_num : (2 : ℚ) ≠ 0)]
        exact bound

/-- Conditioning on a good set changes any event by at most the omitted mass. -/
private theorem conditional_upper {A : Type} [Finite A] [Nonempty A]
    (good test : A → Prop) (hg : 0 < count good) :
    prob (fun u : {a // good a} => test u.val) - prob test ≤
      1 - (count good : ℚ) / Nat.card A := by
  let inside := fun u : {a // good a} => test u.val
  have sub : count inside ≤ count test := by
    apply Nat.card_le_card_of_injective
      (fun u : {b // inside b} => (⟨u.val.val, u.property⟩ : {a // test a}))
    intro u v h
    exact Subtype.ext (Subtype.ext (congrArg (fun w : {a // test a} => w.val) h))
  have bound : count inside ≤ count good :=
    Set.ncard_le_card {a : {a // good a} | inside a}
  have small : count good ≤ Nat.card A := Set.ncard_le_card {a | good a}
  have pos : (0 : ℚ) < Nat.card A := Nat.cast_pos.mpr Nat.card_pos
  have pg : (0 : ℚ) < count good := Nat.cast_pos.mpr hg
  have a := mul_le_mul_of_nonneg_right
    (Nat.cast_le.mpr bound : (count inside : ℚ) ≤ count good)
    (sub_nonneg.mpr (Nat.cast_le.mpr small : (count good : ℚ) ≤ Nat.card A))
  have b := mul_le_mul_of_nonneg_right
    (Nat.cast_le.mpr sub : (count inside : ℚ) ≤ count test) pg.le
  change (count inside : ℚ) / count good - (count test : ℚ) / Nat.card A ≤ _
  field_simp
  linarith

private theorem complement_eq {A : Type} [Finite A] [Nonempty A] (test : A → Prop) :
    prob test + prob (fun x => ¬test x) = 1 := by
  have h : count test + count (fun x => ¬test x) = Nat.card A :=
    Set.ncard_add_ncard_compl {a | test a}
  unfold prob
  rw [← add_div, ← Nat.cast_add, h, div_self (Nat.cast_pos.mpr Nat.card_pos).ne']

/-- A σ-position experiment can read its tape adaptively and stop at any
prefix. With distinct input counters a uniform permutation supplies the
ordered injection. Independent block values supply the full function tape. -/
theorem switching {B : Type} [Finite B] [Nonempty B] (σ : ℕ) (h : σ ≤ Nat.card B)
    (test : (Fin σ → B) → Prop) :
    |prob (fun u : {f : Fin σ → B // Function.Injective f} => test u.val) - prob test| ≤
      (σ : ℚ) * ((σ - 1 : ℕ) : ℚ) / (2 * (Nat.card B : ℚ)) := by
  let good := fun f : Fin σ → B => Function.Injective f
  have inj : count good = (Nat.card B).descFactorial σ := injection_count B σ
  have pos : 0 < count good := inj.symm ▸ Nat.descFactorial_pos.mpr h
  have ne : Nonempty {f : Fin σ → B // good f} := (Nat.card_pos_iff.mp pos).1
  have cost := collision_loss (Nat.card B) Nat.card_pos σ h
  have bound : 1 - (count good : ℚ) / Nat.card (Fin σ → B) ≤
      (σ : ℚ) * ((σ - 1 : ℕ) : ℚ) / (2 * (Nat.card B : ℚ)) := by
    rw [Nat.card_fun, Nat.card_fin, Nat.cast_pow, inj]
    exact cost
  refine le_trans (abs_sub_le_iff.mpr ⟨conditional_upper good test pos, ?_⟩) bound
  have rev := conditional_upper good (fun x => ¬test x) pos
  have full := complement_eq test
  have part := complement_eq (fun u : {x // good x} => test u.val)
  change prob test - prob (fun u : {x // good x} => test u.val) ≤ _
  linarith

end
end QRCS.RCS.Fresh
