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

import FreshView
import FreshProduct

/-! CSX-05. A uniform function of the 128-bit counter and independent
blocks in query order have the same law on every admissible script. -/
set_option autoImplicit false
namespace QRCS.CSX.Fresh
open QRCS.CSX.Counter QRCS.CSX.Record
noncomputable section

abbrev StreamTable := Fin (2^128) → Block

private abbrev Samples (σ : ℕ) := StreamTable × (Fin σ → Block)
variable {σ : ℕ}

/-- Exchange the table interval [n,n+k) with the tape interval [o,o+k). -/
private def exchange (n o k : ℕ) (u : Samples σ) : Samples σ :=
  (fun i => if n ≤ i.val ∧ i.val < n+k then streamAt u.2 (o + (i.val-n)) else u.1 i,
   fun i => if o ≤ i.val ∧ i.val < o+k then streamAt u.1 (n + (i.val-o)) else u.2 i)

private theorem exchange_twice (n o k : ℕ) (hn : n+k < 2^128) (ho : o+k ≤ σ)
    (u : Samples σ) : exchange n o k (exchange n o k u) = u := by
  apply Prod.ext
  · funext i
    by_cases h : n ≤ i.val ∧ i.val < n+k
    · have t : o + (i.val-n) < σ := by omega
      have m : o ≤ o + (i.val-n) ∧ o + (i.val-n) < o+k := by omega
      have a : n + (o + (i.val-n) - o) = i.val := by omega
      simp only [exchange, ite_eq_left h, streamAt, dite_eq_left t, ite_eq_left m, a, dite_eq_left i.isLt]
    · simp only [exchange, ite_eq_right h]
  · funext i
    by_cases h : o ≤ i.val ∧ i.val < o+k
    · have t : n + (i.val-o) < 2^128 := by omega
      have m : n ≤ n + (i.val-o) ∧ n + (i.val-o) < n+k := by omega
      have a : o + (n + (i.val-o) - n) = i.val := by omega
      simp only [exchange, ite_eq_left h, streamAt, dite_eq_left t, ite_eq_left m, a, dite_eq_left i.isLt]
    · simp only [exchange, ite_eq_right h]

private def swapSlices (n o k : ℕ) (hn : n+k < 2^128) (ho : o+k ≤ σ) :
    Samples σ ≃ Samples σ :=
  ⟨exchange n o k, exchange n o k, exchange_twice n o k hn ho, exchange_twice n o k hn ho⟩

private theorem crypt_match (P Q : ℕ → Block) (n o : ℕ) (m : Bytes)
    (eq : ∀ i < charge m.length, P (n+i) = Q (o+i)) : crypt P n m = crypt Q o m := by
  apply List.ext_getElem?
  intro i
  by_cases h : i < m.length
  · rw [crypt, crypt, List.getElem?_zipWith, List.getElem?_zipWith,
        pad_byte _ _ _ _ h, pad_byte _ _ _ _ h, eq _ (by rw [charge_ceil]; omega)]
  · rw [List.getElem?_eq_none (by rw [crypt_length]; omega),
        List.getElem?_eq_none (by rw [crypt_length]; omega)]

private theorem tape_tail (P Q : ℕ → Block) (b : Bool) (o : ℕ) (a : View)
    (h : ∀ j, o ≤ j → P j = Q j) : see P b o a = see Q b o a := by
  induction a generalizing o with
  | done g => rfl
  | ask l r next ih =>
    rw [see, see, crypt_match P Q o o _ (fun j _ => h _ (by omega))]
    exact ih _ _ (fun j hj => h j (by omega))

/-- Each branch preserves its selecting observation, so the choice of
a continuation bijection can be undone from its output. -/
private def byAnswer {A : Type} (f : A → Bytes) (e : Bytes → A ≃ A)
    (stable : ∀ x u, f (e x u) = f u) : A ≃ A where
  toFun u := e (f u) u
  invFun u := (e (f u)).symm u
  left_inv u := by
    dsimp only
    rw [stable, Equiv.symm_apply_apply]
  right_inv u := by
    dsimp only
    have h := stable (f u) ((e (f u)).symm u)
    rw [Equiv.apply_symm_apply] at h
    rw [← h, Equiv.apply_symm_apply]

private def preserves (s : Ledger) (F G : StreamTable) : Prop :=
  ∀ u ∈ s, ∀ i < u.2, streamAt F (u.1 + i) = streamAt G (u.1 + i)

private theorem preserve_prior (s : Ledger) (n o k : ℕ) (fresh : unused s n k)
    (u : Samples σ) : preserves s (exchange n o k u).1 u.1 := by
  intro v hv j hj
  have out : ¬ (n ≤ v.1+j ∧ v.1+j < n+k) := by
    intro h
    exact (fresh v hv).2 (v.1+j-n) (by omega) j hj (by omega)
  unfold streamAt
  split
  · exact ite_eq_right out
  · rfl

/-- Exchanging a record's slices aligns its ciphertext. No later tape
response depends on the overwritten portion. -/
private theorem align (n o k : ℕ) (m : Bytes) (len : charge m.length = k)
    (ho : o+k ≤ σ) (u : Samples σ) :
    crypt (streamAt (exchange n o k u).2) o m = crypt (streamAt u.1) n m ∧
    ∀ j, o+k ≤ j → streamAt (exchange n o k u).2 j = streamAt u.2 j := by
  constructor
  · apply crypt_match
    intro i hi
    have t : o+i < σ := by omega
    have h : o ≤ o+i ∧ o+i < o+k := by omega
    simp only [exchange, streamAt, dite_eq_left t, ite_eq_left h, Nat.add_sub_cancel_left]
  · intro j hj
    unfold streamAt
    split
    · exact ite_eq_right (show ¬ (o ≤ j ∧ j < o+k) by omega)
    · rfl

/-- The recursive bijection leaves all previously queried table addresses
untouched. It therefore preserves the current ciphertext when applied to
the continuation. The final swap moves the current answer onto the tape. -/
private theorem table_coupling (b : Bool) (a : Script) (s : Ledger) (o : ℕ)
    (start : o ≤ σ) (ok : Distinct (σ-o) s a) :
    ∃ e : Samples σ ≃ Samples σ,
      (∀ u, preserves s (e u).1 u.1) ∧
      ∀ u, runScript (streamAt u.1) b a = see (streamAt (e u).2) b o (erase a) := by
  induction a generalizing s o with
  | done g => exact ⟨Equiv.refl _, fun _ _ _ _ _ => rfl, fun _ => rfl⟩
  | ask n l r next ih =>
    rw [Distinct] at ok
    obtain ⟨size, range, cap, fresh, cont⟩ := ok
    let k := charge l.length
    let m := choose b l r
    let seen := (n,k) :: s
    have width : m.length = l.length := choice_size b l r size
    have len : charge m.length = k := congrArg charge width
    have bound : o+k ≤ σ := by unfold k; omega
    have branches : ∀ x : Bytes, ∃ e : Samples σ ≃ Samples σ,
        (∀ u, preserves seen (e u).1 u.1) ∧
        (x.length = l.length → ∀ u, runScript (streamAt u.1) b (next x) =
          see (streamAt (e u).2) b (o+k) (erase (next x))) := by
      intro x
      by_cases hx : x.length = l.length
      · have ok' := cont x hx
        rw [Nat.sub_sub] at ok'
        obtain ⟨e, pre, eq⟩ := ih x seen (o+k) bound ok'
        exact ⟨e, pre, fun _ => eq⟩
      · exact ⟨Equiv.refl _, fun _ _ _ _ _ => rfl, fun h => (hx h).elim⟩
    let branch (x : Bytes) := Classical.choose (branches x)
    have pre (x : Bytes) (u : Samples σ) : preserves seen (branch x u).1 u.1 :=
      (Classical.choose_spec (branches x)).1 u
    let f (u : Samples σ) := crypt (streamAt u.1) n m
    have stable (x : Bytes) (u : Samples σ) : f (branch x u) = f u := by
      apply crypt_match
      intro i hi
      rw [len] at hi
      exact pre x u (n,k) List.mem_cons_self i hi
    refine ⟨(byAnswer f branch stable).trans (swapSlices n o k range bound), ?_, ?_⟩
    · intro u v hv j hj
      let w := branch (f u) u
      exact (preserve_prior s n o k fresh w v hv j hj).trans
        (pre (f u) u v (List.mem_cons_of_mem _ hv) j hj)
    · intro u
      let w := branch (f u) u
      have flen : (f u).length = l.length := (crypt_length _ _ _).trans width
      obtain ⟨swap, tail⟩ := align n o k m len bound w
      have same : crypt (streamAt (exchange n o k w).2) o m = f u :=
        swap.trans (stable (f u) u)
      rw [runScript, erase, see]
      change runScript (streamAt u.1) b (next (f u)) =
        see (streamAt (exchange n o k w).2) b (o+k)
          (erase (next (crypt (streamAt (exchange n o k w).2) o m)))
      rw [same, tape_tail _ _ _ _ _ tail]
      exact (Classical.choose_spec (branches (f u))).2 flen u

/-- An adaptive script with disjoint counter intervals has exactly the
same output probability under a uniform function and independent blocks.
The values of the function may coincide at distinct input counters. -/
theorem table_law (σ : ℕ) (b : Bool) (a : Script) (ok : Distinct σ [] a) :
    prob (fun F : StreamTable => runScript (streamAt F) b a = true) =
      prob (fun t : Fin σ → Block => see (streamAt t) b 0 (erase a) = true) := by
  obtain ⟨e, _, eq⟩ := table_coupling b a [] 0 (Nat.zero_le σ) ok
  have h : prob (fun u : Samples σ => runScript (streamAt u.1) b a = true) =
      prob (fun u : Samples σ => see (streamAt u.2) b 0 (erase a) = true) := by
    unfold prob count
    congr 2
    exact Nat.card_congr (Equiv.subtypeEquiv e (fun u => by rw [eq u]))
  rw [product_right, product_left] at h
  simpa only [avg_const] using h

end
end QRCS.CSX.Fresh
