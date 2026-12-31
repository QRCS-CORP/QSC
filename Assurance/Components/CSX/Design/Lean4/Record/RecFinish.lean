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

import RecMac

/-! CSX-04. Agreement with the block update and finalization branches in QSC. -/

set_option autoImplicit false
namespace QRCS.CSX.Record
open QRCS.CSX.Counter

theorem feed_short (p : Profile) (f : Perm) (m : Mac) (xs : List Byte)
    (h : m.buf.length + xs.length < rate p) :
    feed p f m xs = ⟨m.lanes, m.buf ++ xs⟩ := by
  induction xs generalizing m with
  | nil => simp [feed]
  | cons b bs ih =>
    simp only [List.length_cons] at h
    have ne : (m.buf ++ [b]).length ≠ rate p := by
      simp only [List.length_append, List.length_cons, List.length_nil]
      omega
    rw [feed]
    dsimp only
    rw [ite_eq_right ne, ih]
    · simp
    · simp only [List.length_append, List.length_cons, List.length_nil]
      omega

theorem feed_full (p : Profile) (f : Perm) (m : Mac) (xs : List Byte)
    (valid : m.buf.length < rate p) (h : m.buf.length + xs.length = rate p) :
    feed p f m xs = ⟨mixBlock f m.lanes (m.buf ++ xs), []⟩ := by
  induction xs generalizing m with
  | nil => simp at h; omega
  | cons b bs ih =>
    simp only [List.length_cons] at h
    rw [feed]
    dsimp only
    split
    · have empty : bs = [] := by
        apply List.eq_nil_of_length_eq_zero
        simp only [List.length_append, List.length_cons, List.length_nil] at *
        omega
      rw [empty]
      rfl
    · rw [ih]
      · simp
      · simp only [List.length_append, List.length_cons, List.length_nil] at *
        omega
      · simp only [List.length_append, List.length_cons, List.length_nil]
        omega

/-- When the pending bytes fill the rate, consume precisely the missing
prefix and process the suffix starting with an empty buffer. -/
theorem feed_split (p : Profile) (f : Perm) (m : Mac) (xs : List Byte)
    (valid : m.buf.length < rate p) (h : rate p ≤ m.buf.length + xs.length) :
    feed p f m xs =
      feed p f ⟨mixBlock f m.lanes (m.buf ++ xs.take (rate p - m.buf.length)), []⟩
        (xs.drop (rate p - m.buf.length)) := by
  have full : m.buf.length + (xs.take (rate p - m.buf.length)).length = rate p := by
    rw [List.length_take]
    omega
  have part := feed_append p f m (xs.take (rate p - m.buf.length)) (xs.drop (rate p - m.buf.length))
  rw [List.take_append_drop, feed_full p f m _ valid full] at part
  exact part

/-- Finalization may complete at most one rate block before padding. -/
def prepareFinal (p : Profile) (f : Perm) (m : Mac) : Mac :=
  let n := rate p - m.buf.length
  if m.buf.length + 3 ≥ rate p then
    ⟨mixBlock f m.lanes (m.buf ++ (rightBits p).take n), (rightBits p).drop n⟩
  else ⟨m.lanes, m.buf ++ rightBits p⟩

theorem prepare_exact (p : Profile) (f : Perm) (m : Mac) (valid : m.buf.length < rate p) :
    feed p f m (rightBits p) = prepareFinal p f m := by
  have size : (rightBits p).length = 3 := rfl
  have limit : 3 < rate p := by cases p <;> decide
  unfold prepareFinal
  dsimp only
  split
  · rw [feed_split p f _ _ valid (by omega), feed_short]
    · simp only [List.nil_append]
    · simp only [List.length_nil, List.length_drop, size]
      omega
  · exact feed_short p f _ _ (by omega)

theorem last_exact (p : Profile) (xs : List Byte) (valid : xs.length < rate p) :
    (lastBlock p xs).length = rate p ∧
    (lastBlock p xs).take xs.length = xs ∧
    (lastBlock p xs)[rate p - 1]? = some (if xs.length + 1 = rate p then 0x84 else 0x80) := by
  unfold lastBlock
  split
  · rename_i h
    simp [h, show rate p - 1 = xs.length by omega]
    rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
    rfl
  · rename_i h
    have hl : (xs ++ [0x04] ++ List.replicate (rate p - xs.length - 2) 0).length = rate p - 1 := by
      simp only [List.length_append, List.length_cons, List.length_nil, List.length_replicate]
      omega
    refine ⟨?_, ?_, ?_⟩
    · rw [List.length_append, hl, List.length_cons, List.length_nil]
      omega
    · simp [List.append_assoc]
    · rw [← hl, List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
      rfl

/-- The state after squeezing the full profile tag, using the source split. -/
def retained (p : Profile) (f : Perm) (m : Mac) : Lanes :=
  let a := prepareFinal p f m
  mixBlock f a.lanes (lastBlock p a.buf)

/-- The source split retains the same squeeze bytes and live lanes as
byte-oriented feeding. The next update starts at position zero. -/
theorem finish_exact (p : Profile) (f : Perm) (m : Mac) (valid : m.buf.length < rate p) :
    finish p f m = (tagPrefix p (retained p f m), ⟨retained p f m, []⟩) ∧
    (finish p f m).1.length = tagBytes p ∧
    (lastBlock p (prepareFinal p f m).buf).length = rate p := by
  have h := feed_valid p f m (rightBits p) valid
  rw [prepare_exact p f m valid] at h
  refine ⟨?_, finish_length p f m, (last_exact _ _ h).1⟩
  unfold finish
  rw [prepare_exact p f m valid]
  rfl

/-- All 64 emitted bytes are a prefix of the very state retained at the checkpoint. -/
theorem tag_byte (p : Profile) (f : Perm) (m : Mac) (i : Fin 64)
    (valid : m.buf.length < rate p) :
    (finish p f m).1[i.val]? = some (retained p f m ⟨i.val, by omega⟩) := by
  have bound : i.val < tagBytes p := i.isLt
  rw [(finish_exact p f m valid).1]
  simp only [tagPrefix, List.getElem?_take, ite_eq_left bound, List.getElem?_ofFn,
    dite_eq_left (show i.val < 200 by omega)]

/-- Equality at the rate boundary empties the buffer. A split after two
or one bytes of the right encoding leaves its exact suffix pending. -/
theorem finish_edges (p : Profile) (f : Perm) (m : Mac) :
    (m.buf.length + 3 = rate p → (prepareFinal p f m).buf = []) ∧
    (m.buf.length + 2 = rate p → (prepareFinal p f m).buf = [2]) ∧
    (m.buf.length + 1 = rate p → (prepareFinal p f m).buf = [0, 2]) := by
  unfold prepareFinal
  dsimp only
  refine ⟨?_, ?_, ?_⟩
  · intro h
    rw [ite_eq_left (by omega), show rate p - m.buf.length = 3 by omega]
    rfl
  · intro h
    rw [ite_eq_left (by omega), show rate p - m.buf.length = 2 by omega]
    rfl
  · intro h
    rw [ite_eq_left (by omega), show rate p - m.buf.length = 1 by omega]
    cases p <;> rfl

/-- Both profiles squeeze once. Each encoding appends width two. -/
theorem tag_bits (p : Profile) :
    rate p = 72 ∧ tagBytes p = 64 ∧ rightBits p = [2, 0, 2] :=
  by cases p <;> decide

/-- The live position advances modulo the profile rate even across several blocks. -/
theorem feed_position (p : Profile) (f : Perm) (m : Mac) (xs : List Byte)
    (h : m.buf.length < rate p) :
    (feed p f m xs).buf.length = (m.buf.length + xs.length) % rate p := by
  induction xs generalizing m with
  | nil => simp [feed, Nat.mod_eq_of_lt h]
  | cons b bs ih =>
    rw [feed]
    dsimp only
    split
    · rename_i he
      rw [ih ⟨mixBlock f m.lanes (m.buf ++ [b]), []⟩ (profile_bounds p).1]
      simp only [List.length_append, List.length_cons, List.length_nil, Nat.zero_add] at he ⊢
      rw [show m.buf.length + (bs.length + 1) = bs.length + rate p by omega,
        Nat.add_mod_right]
    · rename_i hn
      simp only [List.length_append, List.length_cons, List.length_nil] at hn
      rw [ih ⟨m.lanes, m.buf ++ [b]⟩ (by simp only [List.length_append, List.length_cons, List.length_nil]; omega)]
      simp only [List.length_append, List.length_cons, List.length_nil]
      rw [show m.buf.length + 1 + bs.length = m.buf.length + (bs.length + 1) by omega]

/-- The low seven bits of the domain byte are 0x04 even when the last bit
of the rate block falls on the same byte. -/
theorem domain_exact (p : Profile) (xs : List Byte) :
    (lastBlock p xs)[xs.length]? = some (if xs.length + 1 = rate p then 0x84 else 0x04) := by
  unfold lastBlock
  split
  · rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
    rfl
  · simp only [List.append_assoc]
    rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
    rfl
end QRCS.CSX.Record
