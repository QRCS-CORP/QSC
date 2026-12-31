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

import CtrBase

/-! CSX-03. Unsigned little-endian counter words and the scalar and batched updates. -/
set_option autoImplicit false
namespace QRCS.CSX.Counter

/-- The two 64-bit words in state slots 12 and 13, low word first. -/
structure Limbs where
  lo : Word
  hi : Word

def split128 (v : Nat) : Limbs :=
  ⟨BitVec.ofNat 64 v, BitVec.ofNat 64 (v / 2^64)⟩

def value (c : Limbs) : Nat := c.lo.toNat + 2^64 * c.hi.toNat

theorem value_split (v : Nat) (hv : v < 2^128) : value (split128 v) = v := by
  simp only [value, split128, BitVec.toNat_ofNat]
  omega

theorem split_value (c : Limbs) : split128 (value c) = c := by
  cases c with
  | mk lo hi =>
    have hlo := lo.isLt
    have hhi := hi.isLt
    simp only [value, split128, Limbs.mk.injEq, ← BitVec.toNat_inj, BitVec.toNat_ofNat]
    omega

/-- Unsigned low-word comparison and masked increment as in csx_increment512. -/
def addLane (c : Limbs) (k : Nat) : Limbs :=
  let next := c.lo + BitVec.ofNat 64 k
  ⟨next, if next.toNat < c.lo.toNat then c.hi + 1 else c.hi⟩

theorem addLane_exact (v k : Nat) (hk : k < 2^64) (h : v + k < 2^128) :
    addLane (split128 v) k = split128 (v + k) := by
  simp only [addLane, split128, Limbs.mk.injEq, ← BitVec.toNat_inj,
    BitVec.toNat_add, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hk]
  split <;> simp only [BitVec.toNat_add, BitVec.toNat_ofNat, show (1 : Word).toNat = 1 by decide]
    <;> omega

/-- Scalar csx_increment and the second ARM lane test for zero after a unit step. -/
def step (c : Limbs) : Limbs :=
  let next := c.lo + 1
  ⟨next, if next = 0 then c.hi + 1 else c.hi⟩

theorem step_exact (v : Nat) (hv : v + 1 < 2^128) :
    step (split128 v) = split128 (v + 1) := by
  rw [← addLane_exact v 1 (by decide) hv]
  have h : ∀ x : Word, x + 1 = 0 ↔ (x + 1).toNat < x.toNat := by
    intro x
    have := x.isLt
    rw [← BitVec.toNat_inj, BitVec.toNat_add, show (0 : Word).toNat = 0 by decide, show (1 : Word).toNat = 1 by decide]
    omega
  unfold step addLane
  simp only [h]
  rfl

def ticks (c : Limbs) : Nat → Limbs
  | 0 => c
  | n + 1 => step (ticks c n)

theorem ticks_exact (v n : Nat) (h : v + n < 2^128) :
    ticks (split128 v) n = split128 (v + n) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [ticks, ih (by omega)]
    exact step_exact _ h

/-- Flipping the sign bit translates the unsigned range by minus 2^63. -/
private theorem bias (x : Word) :
    (x ^^^ BitVec.intMin 64).toInt = (x.toNat : Int) - 2^63 := by
  have hx := x.isLt
  have mod : (x.toNat ^^^ 2^63) % 2^63 = x.toNat % 2^63 := by
    rw [Nat.xor_mod_two_pow, Nat.mod_self, Nat.xor_zero]
  have div : (x.toNat ^^^ 2^63) / 2^63 = 1 - x.toNat / 2^63 := by
    rw [Nat.xor_div_two_pow, Nat.div_self (by decide)]
    rcases (show x.toNat / 2^63 = 0 ∨ x.toNat / 2^63 = 1 by omega) with a | a <;>
      rw [a] <;> decide
  unfold BitVec.toInt
  rw [BitVec.toNat_xor, show (BitVec.intMin 64).toNat = 2^63 by decide]
  split <;> omega

/-- csx_increment256 compares signed biased values and subtracts an all-ones carry mask. -/
def biasedLane (c : Limbs) (k : Nat) : Limbs :=
  let next := c.lo + BitVec.ofNat 64 k
  let mask := if (next ^^^ BitVec.intMin 64).slt (c.lo ^^^ BitVec.intMin 64)
              then BitVec.allOnes 64 else 0
  ⟨next, c.hi - mask⟩

theorem biased_exact (c : Limbs) (k : Nat) : biasedLane c k = addLane c k := by
  have cmp (x y : Word) :
      (x ^^^ BitVec.intMin 64).slt (y ^^^ BitVec.intMin 64) = true ↔ x.toNat < y.toNat := by
    rw [BitVec.slt, decide_eq_true_iff, bias, bias]
    omega
  simp only [biasedLane, addLane, cmp]
  split
  · rw [BitVec.sub_eq_add_neg, show -BitVec.allOnes 64 = (1 : Word) by decide]
  · rw [show (0 : Word) = 0#64 by rfl, BitVec.sub_zero]

/-- A logical output lane starts at offset i and advances by w after each batch.
The x86 stores read the physical lanes in reverse so that offset 0 is first. -/
def laneAt (v w i : Nat) : Nat → Limbs
  | 0 => addLane (split128 v) i
  | j + 1 => addLane (laneAt v w i j) w

private theorem lane_exact (v w i j : Nat) (hw : w < 2^64) (hi : i < w)
    (h : v + j*w + i < 2^128) : laneAt v w i j = split128 (v + j*w + i) := by
  induction j with
  | zero =>
    rw [laneAt, Nat.zero_mul, Nat.add_zero, addLane_exact _ _ (by omega) (by simpa using h)]
  | succ j ih =>
    rw [Nat.succ_mul] at h ⊢
    rw [laneAt, ih (by omega), addLane_exact _ _ hw (by omega)]
    congr 1
    omega

/-- Only the counters actually used for output and the next stored counter need
to be representable. The final updates of discarded higher lanes are irrelevant. -/
theorem batch_exact (v w n i : Nat) (hw : w = 2 ∨ w = 4 ∨ w = 8)
    (h : v + n*w < 2^128) (hi : i < w) :
    (∀ j, j < n → laneAt v w i j = split128 (v + j*w + i)) ∧
    laneAt v w 0 n = split128 (v + n*w) := by
  constructor
  · intro j hj
    have le := Nat.mul_le_mul_right w hj
    rw [Nat.succ_mul] at le
    exact lane_exact _ _ _ _ (by omega) hi (by omega)
  · exact lane_exact _ _ _ _ (by omega) (by omega) h

end QRCS.CSX.Counter
