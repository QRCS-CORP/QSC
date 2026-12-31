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

import Std

/-!
SCB-05. Count independent draws with replacement. A draw is exceptional
when it repeats a previous value or appears in a fixed list of guesses.
-/

set_option autoImplicit false
namespace QRCS.SCB.Ideal

variable {α : Type}

/-- All ordered k-tuples with one equally weighted choice per coordinate.
A value can be drawn more than once. -/
def draws (pool : List α) : Nat → List (List α)
  | 0 => [[]]
  | k + 1 => (draws pool k).flatMap fun xs => pool.map fun x => x :: xs

private theorem extension_size (pool : List α) (tails : List (List α)) :
    (tails.flatMap fun xs => pool.map fun x => x :: xs).length =
      tails.length * pool.length := by
  induction tails with
  | nil => simp
  | cons xs tails ih =>
    rw [List.flatMap_cons, List.length_append, List.length_map, ih, List.length_cons,
      Nat.succ_mul, Nat.add_comm]

/-- Cardinality of the ordered product space. -/
theorem draws_length (pool : List α) (k : Nat) :
    (draws pool k).length = pool.length ^ k := by
  induction k with
  | zero => rfl
  | succ k ih => rw [draws, extension_size, ih, Nat.pow_succ]

/-- Every sampled tuple has exactly k entries. -/
theorem draw_size (pool : List α) (k : Nat) (xs : List α) (h : xs ∈ draws pool k) :
    xs.length = k := by
  induction k generalizing xs with
  | zero =>
    rw [draws, List.mem_singleton] at h
    rw [h, List.length_nil]
  | succ k ih =>
    rw [draws, List.mem_flatMap] at h
    obtain ⟨tail, ht, hx⟩ := h
    obtain ⟨x, _, rfl⟩ := List.mem_map.mp hx
    rw [List.length_cons, ih tail ht]

/-- The number of unordered pairs of positions in k draws. -/
def pairs : Nat → Nat
  | 0 => 0
  | k + 1 => pairs k + k

theorem pairs_twice (k : Nat) : 2 * pairs k = k * (k - 1) := by
  induction k with
  | zero => rfl
  | succ k ih =>
    rw [pairs, Nat.mul_add, ih, Nat.mul_sub, Nat.mul_one, Nat.add_sub_cancel, Nat.succ_mul k k]
    have bound : k ≤ k * k := by
      cases k with
      | zero => exact Nat.le_refl _
      | succ n => exact Nat.le_mul_of_pos_right _ (Nat.succ_pos _)
    omega

/-- No sampled value is repeated or belongs to the forbidden list. -/
def Good (G xs : List α) : Prop := xs.Nodup ∧ ∀ x ∈ xs, x ∉ G

variable [DecidableEq α]

instance (G xs : List α) : Decidable (Good G xs) := by
  unfold Good
  infer_instance

/-- Each forbidden value can account for at most one selected element
of a pool without duplicates. The forbidden list may itself repeat. -/
private theorem selected_le (pool G : List α) (p : α → Bool)
    (unique : pool.Nodup) (covers : ∀ x ∈ pool, p x = true → x ∈ G) :
    (pool.filter p).length ≤ G.length := by
  induction pool generalizing G with
  | nil => simp
  | cons x pool ih =>
    obtain ⟨absent, tail⟩ := List.nodup_cons.mp unique
    rw [List.filter_cons]
    split
    · next selected =>
      have hit := covers x List.mem_cons_self selected
      have rest : (pool.filter p).length ≤ (G.erase x).length := by
        apply ih _ tail
        intro y hy py
        have ne : y ≠ x := by rintro rfl; exact absent hy
        exact (List.mem_erase_of_ne ne).mpr (covers y (List.mem_cons_of_mem _ hy) py)
      rw [List.length_erase_of_mem hit] at rest
      have := List.length_pos_of_mem hit
      rw [List.length_cons]
      omega
    · exact ih _ tail (fun y hy => covers y (List.mem_cons_of_mem _ hy))

/-- Given a good tail, a new draw can create an exception only if it is
forbidden or equals one of the tail entries. -/
private theorem new_exceptions (pool G xs : List α) (unique : pool.Nodup)
    (good : Good G xs) :
    ((pool.map fun x => x :: xs).filter (fun ys => decide (¬ Good G ys))).length ≤
      G.length + xs.length := by
  rw [List.filter_map, List.length_map, ← List.length_append]
  apply selected_le _ _ _ unique
  intro x _ selected
  apply Decidable.byContradiction
  intro no
  have hg : x ∉ G := fun h => no (List.mem_append.mpr (.inl h))
  have hx : x ∉ xs := fun h => no (List.mem_append.mpr (.inr h))
  have ok : Good G (x :: xs) :=
    ⟨List.nodup_cons.mpr ⟨hx, good.1⟩, List.forall_mem_cons.mpr ⟨hg, good.2⟩⟩
  exact of_decide_eq_true selected ok

/-- Charge every extension of an exceptional tail and at most |G| + k
extensions of each other tail. -/
private theorem count_step (pool G : List α) (k : Nat) (tails : List (List α))
    (unique : pool.Nodup) (size : ∀ xs ∈ tails, xs.length = k) :
    let bad := fun xs => decide (¬ Good G xs)
    ((tails.flatMap fun xs => pool.map fun x => x :: xs).filter bad).length ≤
      (tails.filter bad).length * pool.length + tails.length * (G.length + k) := by
  dsimp only
  induction tails with
  | nil => simp
  | cons xs tails ih =>
    have rest := ih (fun ys hy => size ys (List.mem_cons_of_mem _ hy))
    have len := size xs List.mem_cons_self
    rw [List.flatMap_cons, List.filter_append, List.length_append, List.filter_cons,
      List.length_cons, Nat.succ_mul]
    split
    · have bound := List.length_filter_le (fun ys => decide (¬ Good G ys))
        (pool.map fun x => x :: xs)
      rw [List.length_map] at bound
      rw [List.length_cons, Nat.succ_mul]
      omega
    · next missed =>
      have good : Good G xs := by simpa using missed
      have bound := new_exceptions pool G xs unique good
      rw [len] at bound
      omega

/-- Exact integer form of the union bound for a uniform sample.
It remains valid when the right side exceeds the entire sample space. -/
theorem bad_count (pool G : List α) (k : Nat) (h : pool.Nodup) :
    ((draws pool k).filter (fun xs => decide (¬ Good G xs))).length * pool.length ≤
      (draws pool k).length * (k * G.length + pairs k) := by
  induction k with
  | zero => simp [draws, Good, pairs]
  | succ k ih =>
    have step := count_step pool G k (draws pool k) h (draw_size pool k)
    rw [draws, extension_size]
    apply Nat.le_trans (Nat.mul_le_mul_right pool.length step)
    have lift := Nat.add_le_add_right ih ((draws pool k).length * (G.length + k))
    apply Nat.le_trans (Nat.mul_le_mul_right pool.length lift)
    rw [← Nat.mul_add, Nat.mul_right_comm, Nat.succ_mul, pairs]
    have eq : k * G.length + pairs k + (G.length + k) =
        k * G.length + G.length + (pairs k + k) := by omega
    exact Nat.le_of_eq (congrArg (fun x => (draws pool k).length * pool.length * x) eq)

end QRCS.SCB.Ideal
