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

import CtrBytes

/-! RCS-03. Relate the four little-endian words and the C exhaustion guard
to the unsigned 256-bit counter. -/

set_option autoImplicit false
namespace QRCS.RCS.Counter
open QRCS.RCS.Model

/-- Read the eight bytes at the given byte offset, least significant first. -/
def readLE64 (xs : List Byte) (offset : Nat) : BitVec 64 :=
  BitVec.ofNat 64 (decode ((xs.drop offset).take 8))

/-- Use exactly the high three words for the bitwise conjunction.
The low word is tested against the remaining capacity when all are maximal. -/
def limbGuard (xs : List Byte) (count : Nat) : Prop :=
  (readLE64 xs 8 &&& readLE64 xs 16 &&& readLE64 xs 24) ≠ BitVec.allOnes 64 ∨
    count ≤ 2^64 - 1 - (readLE64 xs 0).toNat

instance (xs : List Byte) (count : Nat) : Decidable (limbGuard xs count) := by
  unfold limbGuard
  infer_instance

private theorem decode_append (xs ys : List Byte) :
    decode (xs ++ ys) = decode xs + 256 ^ xs.length * decode ys := by
  induction xs with
  | nil => simp [decode]
  | cons x xs ih =>
    rw [List.cons_append, decode, ih, decode, List.length_cons, Nat.pow_succ,
        Nat.mul_comm (256 ^ xs.length) 256, Nat.mul_assoc, Nat.mul_add, Nat.add_assoc]

theorem readLE64_value (xs : List Byte) (offset : Nat) :
    (readLE64 xs offset).toNat = decode ((xs.drop offset).take 8) := by
  rw [readLE64, BitVec.toNat_ofNat]
  apply Nat.mod_eq_of_lt
  apply Nat.lt_of_lt_of_le (decode_lt _)
  change 256 ^ _ ≤ 256 ^ 8
  apply Nat.pow_le_pow_right (by decide)
  rw [List.length_take]
  exact Nat.min_le_left _ _

private theorem decode_step (xs : List Byte) (offset : Nat) (h : offset + 8 ≤ xs.length) :
    decode (xs.drop offset) =
      (readLE64 xs offset).toNat + 2^64 * decode (xs.drop (offset + 8)) := by
  have len : ((xs.drop offset).take 8).length = 8 := by
    rw [List.length_take, List.length_drop, Nat.min_eq_left (by omega)]
  have eq := decode_append ((xs.drop offset).take 8) ((xs.drop offset).drop 8)
  rw [List.take_append_drop, List.drop_drop, len] at eq
  rw [readLE64_value]
  exact eq

/-- The encoding determines all four words, and the words reconstruct the
entire counter in increasing order of significance. -/
theorem decode_words (xs : List Byte) (h : xs.length = 32) :
    decode xs = (readLE64 xs 0).toNat +
      2^64 * ((readLE64 xs 8).toNat +
      2^64 * ((readLE64 xs 16).toNat + 2^64 * (readLE64 xs 24).toNat)) := by
  have a := decode_step xs 0 (by omega)
  rw [List.drop_zero, decode_step xs 8 (by omega), decode_step xs 16 (by omega),
    decode_step xs 24 (by omega), List.drop_eq_nil_of_le (by omega), decode,
    Nat.mul_zero, Nat.add_zero] at a
  exact a

/-- The bitwise mask is maximal exactly when all three high words are maximal. -/
theorem high_mask (a b c : BitVec 64) :
    (a &&& b &&& c) = BitVec.allOnes 64 ↔
    a.toNat = 2^64 - 1 ∧ b.toNat = 2^64 - 1 ∧ c.toNat = 2^64 - 1 := by
  rw [BitVec.and_eq_allOnes_iff, BitVec.and_eq_allOnes_iff, and_assoc,
      ← BitVec.toNat_inj, ← BitVec.toNat_inj, ← BitVec.toNat_inj, BitVec.toNat_allOnes]

/-- The source guard requires a representable post-call counter even when
the last nonempty block needs only a single byte. -/
theorem guard_serialized (xs : List Byte) (count : Nat) (hx : xs.length = 32)
    (hc : count < 2^64) :
    limbGuard xs count ↔ decode xs + count < 2^256 := by
  rw [limbGuard, ne_eq, high_mask, decode_words xs hx]
  have h₀ := (readLE64 xs 0).isLt
  have h₁ := (readLE64 xs 8).isLt
  have h₂ := (readLE64 xs 16).isLt
  have h₃ := (readLE64 xs 24).isLt
  omega

theorem limb_guard (v count : Nat) (hv : v < 2^256) (hc : count < 2^64) :
    limbGuard (little 32 v) count ↔ v + count < 2^256 := by
  rw [guard_serialized _ count (little_length _ _) hc, decode_little 32 v hv]

end QRCS.RCS.Counter
