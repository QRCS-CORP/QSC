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

import FreshPad

/-! CSX-05. Reindexing the finite tape couples the two challenge bits
with exactly equal observable ciphertexts on every adaptive branch. -/

set_option autoImplicit false
namespace QRCS.CSX.Fresh
open QRCS.CSX.Counter QRCS.CSX.Record
noncomputable section

private abbrev Tape (σ : ℕ) := Fin σ → Block

private theorem cipher_byte (P : ℕ → Block) (o : ℕ) (m : List Byte)
    (i : ℕ) (hi : i < m.length) :
    (crypt P o m)[i]? =
      some (m[i] ^^^ P (o + i / 128) ⟨i % 128, by omega⟩) := by
  rw [crypt, List.getElem?_zipWith, pad_byte _ _ _ _ hi, List.getElem?_eq_getElem hi]

private theorem cipher_congr (P Q : ℕ → Block) (o : ℕ) (m : List Byte)
    (h : ∀ j, o ≤ j → j < o + charge m.length → P j = Q j) :
    crypt P o m = crypt Q o m := by
  apply List.ext_getElem?
  intro i
  by_cases hi : i < m.length
  · rw [cipher_byte _ _ _ _ hi, cipher_byte _ _ _ _ hi,
        h _ (by omega) (by rw [charge_ceil]; omega)]
  · rw [List.getElem?_eq_none (by rw [crypt_length]; omega),
        List.getElem?_eq_none (by rw [crypt_length]; omega)]

/-- Later queries cannot observe any earlier tape position. -/
private theorem see_congr (P Q : ℕ → Block) (b : Bool) (o : ℕ) (a : View)
    (h : ∀ j, o ≤ j → P j = Q j) : see P b o a = see Q b o a := by
  induction a generalizing o with
  | done g => rfl
  | ask l r next ih =>
    rw [see, see, cipher_congr P Q o _ (fun j hj _ => h j hj)]
    exact ih _ _ (fun j hj => h j (by omega))

private def delta (l r : List Byte) (o j : ℕ) (k : Fin 128) : Byte :=
  if o ≤ j ∧ j < o + charge l.length then
    let i := (j - o) * 128 + k.val
    l[i]?.getD 0 ^^^ r[i]?.getD 0
  else 0#8

variable {σ : ℕ}

private def flipTape (l r : List Byte) (o : ℕ) (u : Tape σ) : Tape σ :=
  fun i j => delta l r o i.val j ^^^ u i j

private theorem flip_twice (l r : List Byte) (o : ℕ) (u : Tape σ) :
    flipTape l r o (flipTape l r o u) = u := by
  funext i j
  simp only [flipTape, ← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

private def shift (l r : List Byte) (o : ℕ) : Tape σ ≃ Tape σ :=
  ⟨flipTape l r o, flipTape l r o, flip_twice l r o, flip_twice l r o⟩

private theorem shift_outside (l r : List Byte) (o : ℕ) (u : Tape σ) (i : Fin σ)
    (h : ¬ (o ≤ i.val ∧ i.val < o + charge l.length)) :
    shift l r o u i = u i := by
  funext j
  change delta l r o i.val j ^^^ u i j = u i j
  rw [delta, ite_eq_right h, BitVec.zero_xor]

/-- Every used byte lies in the charged interval, including the last
partial block. No change to an unobserved tail is needed. -/
private theorem swap_answer (l r : List Byte) (o : ℕ) (u : Tape σ)
    (len : l.length = r.length) (cap : o + charge l.length ≤ σ) :
    crypt (streamAt (shift l r o u)) o l = crypt (streamAt u) o r := by
  apply List.ext_getElem?
  intro i
  by_cases hi : i < l.length
  · have hr : i < r.length := by omega
    have endpos : o + i / 128 < o + charge l.length := by rw [charge_ceil]; omega
    have bound : o + i / 128 < σ := by omega
    have idx : (o + i / 128 - o) * 128 + i % 128 = i := by omega
    rw [cipher_byte _ _ _ _ hi, cipher_byte _ _ _ _ hr, streamAt, streamAt,
        dite_eq_left bound, dite_eq_left bound]
    change some (l[i] ^^^ (delta l r o (o + i / 128) ⟨i % 128, by omega⟩ ^^^ _)) = _
    simp only [delta, Nat.le_add_right, endpos, and_self, ↓reduceIte, idx,
      List.getElem?_eq_getElem hi, List.getElem?_eq_getElem hr, Option.getD_some,
      ← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]
  · rw [List.getElem?_eq_none (by rw [crypt_length]; omega),
        List.getElem?_eq_none (by rw [crypt_length]; omega)]

/-- A family of permutations indexed by an observation gives a single
permutation if each member preserves that observation. -/
private def branchEquiv {A X : Type} (F : A → X) (e : X → A ≃ A)
    (stable : ∀ x a, F (e x a) = F a) : A ≃ A where
  toFun a := e (F a) a
  invFun a := (e (F a)).symm a
  left_inv a := by
    dsimp only
    rw [stable, Equiv.symm_apply_apply]
  right_inv a := by
    dsimp only
    have same := stable (F a) ((e (F a)).symm a)
    rw [Equiv.apply_symm_apply] at same
    rw [← same, Equiv.apply_symm_apply]

/-- For any remaining strategy and sufficient unused tape, a permutation
fixing the past makes both executions choose the same final guess. -/
private theorem couple (o : ℕ) (a : View) (start : o ≤ σ)
    (cap : FitsPad (σ - o) a) :
    ∃ e : Tape σ ≃ Tape σ,
      (∀ u (i : Fin σ), i.val < o → e u i = u i) ∧
      ∀ u, see (streamAt u) true o a = see (streamAt (e u)) false o a := by
  induction a generalizing o with
  | done g => exact ⟨Equiv.refl _, fun _ _ _ => rfl, fun _ => rfl⟩
  | ask l r next ih =>
    rw [FitsPad] at cap
    let j := o + charge l.length
    have bound : j ≤ σ := by unfold j; omega
    have branches : ∀ x : List Byte, ∃ e : Tape σ ≃ Tape σ,
        (∀ u (i : Fin σ), i.val < j → e u i = u i) ∧
        (x.length = l.length → ∀ u,
          see (streamAt u) true j (next x) = see (streamAt (e u)) false j (next x)) := by
      intro x
      by_cases hx : x.length = l.length
      · have ok := cap.2.2 x hx
        rw [Nat.sub_sub] at ok
        obtain ⟨e, pre, eq⟩ := ih x j bound ok
        exact ⟨e, pre, fun _ => eq⟩
      · exact ⟨Equiv.refl _, fun _ _ _ => rfl, fun h => (hx h).elim⟩
    let perm (x : List Byte) := Classical.choose (branches x)
    have pre (x : List Byte) (u : Tape σ) (i : Fin σ) (hi : i.val < j) :
        perm x u i = u i := (Classical.choose_spec (branches x)).1 u i hi
    let F (u : Tape σ) := crypt (streamAt u) o l
    have stable (x : List Byte) (u : Tape σ) : F (perm x u) = F u := by
      apply cipher_congr
      intro i _ hi
      have lt : i < σ := Nat.lt_of_lt_of_le hi bound
      rw [streamAt, streamAt, dite_eq_left lt, dite_eq_left lt, pre x u _ hi]
    refine ⟨(shift l r o).trans (branchEquiv F perm stable), ?_, ?_⟩
    · intro u i hi
      rw [Equiv.trans_apply]
      change perm _ (shift l r o u) i = _
      rw [pre _ _ _ (show i.val < j by unfold j; omega), shift_outside l r o u i (by omega)]
    · intro u
      let w := shift l r o u
      have swap : F w = crypt (streamAt u) o r := swap_answer l r o u cap.1 bound
      have same : crypt (streamAt (perm (F w) w)) o l = F w := stable (F w) w
      have len : (F w).length = l.length := crypt_length _ _ _
      have top : ∀ i, j ≤ i → streamAt u i = streamAt w i := by
        intro i hi
        unfold streamAt
        split
        · exact (shift_outside l r o u _ (by unfold j at hi; simp only; omega)).symm
        · rfl
      rw [see, see]
      change see (streamAt u) true j (next (crypt (streamAt u) o r)) =
        see (streamAt (perm (F w) w)) false j
          (next (crypt (streamAt (perm (F w) w)) o l))
      rw [same, ← swap, see_congr _ _ _ _ _ top]
      exact (Classical.choose_spec (branches (F w))).2 len w

/-- The two bit experiments have equally many accepting tapes. -/
theorem blind (σ : ℕ) (a : View) (ok : FitsPad σ a) :
    prob (fun u : Fin σ → Block => see (streamAt u) true 0 a = true) =
    prob (fun u : Fin σ → Block => see (streamAt u) false 0 a = true) := by
  obtain ⟨e, _, h⟩ := couple 0 a (Nat.zero_le σ) ok
  unfold prob count
  congr 2
  exact Nat.card_congr (Equiv.subtypeEquiv e (fun u => by rw [h u]))

end
end QRCS.CSX.Fresh
