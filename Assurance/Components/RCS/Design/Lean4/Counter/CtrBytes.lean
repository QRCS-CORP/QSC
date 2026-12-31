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

import RcsByte

/-! RCS-03. Little-endian byte encoding and low-to-high carry propagation. -/

set_option autoImplicit false
namespace QRCS.RCS.Counter
open QRCS.RCS.Model

/-- Emit exactly size bytes, least significant byte first. -/
def little : Nat → Nat → List Byte
  | 0, _ => []
  | size + 1, value => BitVec.ofNat 8 value :: little size (value / 256)

/-- The unsigned value of a little-endian sequence of bytes. -/
def decode : List Byte → Nat
  | [] => 0
  | x :: xs => x.toNat + 256 * decode xs

/-- Increment until the newly written byte is nonzero or the buffer ends. -/
def increment : List Byte → List Byte
  | [] => []
  | x :: xs =>
    let y := x + 1
    y :: (if y = 0 then increment xs else xs)

theorem little_length (size value : Nat) : (little size value).length = size := by
  induction size generalizing value with
  | zero => rfl
  | succ k ih => rw [little, List.length_cons, ih]

theorem decode_lt (xs : List Byte) : decode xs < 256 ^ xs.length := by
  induction xs with
  | nil => decide
  | cons x xs ih =>
    have hx : x.toNat < 256 := x.isLt
    rw [decode, List.length_cons, Nat.pow_succ]
    omega

theorem decode_little (size value : Nat) (h : value < 256 ^ size) :
    decode (little size value) = value := by
  induction size generalizing value with
  | zero => simp only [Nat.pow_zero] at h; rw [little, decode]; omega
  | succ k ih =>
    rw [Nat.pow_succ] at h
    rw [little, decode, ih _ (by omega), BitVec.toNat_ofNat]
    change value % 256 + 256 * (value / 256) = value
    omega

theorem little_decode (xs : List Byte) : little xs.length (decode xs) = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    have hx : x.toNat < 256 := x.isLt
    rw [List.length_cons, decode, little,
      show (x.toNat + 256 * decode xs) / 256 = decode xs from by omega, ih]
    congr 1
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_ofNat]
    change (x.toNat + 256 * decode xs) % 256 = x.toNat
    omega

private theorem carry_iff (n : Nat) : BitVec.ofNat 8 n = 0 ↔ n % 256 = 0 := by
  constructor
  · intro h
    have he := congrArg BitVec.toNat h
    rw [BitVec.toNat_ofNat] at he
    exact he
  · exact fun h => BitVec.eq_of_toNat_eq (by rw [BitVec.toNat_ofNat]; exact h)

/-- Carry propagates through exactly the bytes that rolled over. A
representable successor gives the same result as incrementing the integer. -/
theorem increment_little (size value : Nat) (h : value + 1 < 256 ^ size) :
    increment (little size value) = little size (value + 1) := by
  induction size generalizing value with
  | zero => rw [Nat.pow_zero] at h; omega
  | succ k ih =>
    rw [Nat.pow_succ] at h
    have hb : BitVec.ofNat 8 value + 1 = BitVec.ofNat 8 (value + 1) :=
      (BitVec.ofNat_add _ _).symm
    rw [little, increment, little]
    dsimp only
    rw [hb]
    split
    · rename_i hz
      have hc := (carry_iff _).mp hz
      rw [ih _ (by omega), show (value + 1) / 256 = value / 256 + 1 from by omega]
    · rename_i hn
      have hc := mt (carry_iff _).mpr hn
      rw [show (value + 1) / 256 = value / 256 from by omega]

/-- The input to the 32-byte block transform before incrementing. -/
def counterBlock (n : Nat) : Block :=
  fun i => (little 32 n)[i.val]'(by rw [little_length]; exact i.isLt)

theorem block_bytes (n : Nat) : List.ofFn (counterBlock n) = little 32 n := by
  apply List.ext_getElem
  · rw [List.length_ofFn, little_length]
  · intro i _ _
    rw [List.getElem_ofFn]
    rfl

/-- All 256-bit starting counters have a unique serialized block. -/
theorem block_decode (n : Nat) (hn : n < 2^256) :
    decode (List.ofFn (counterBlock n)) = n := by
  rw [block_bytes]
  exact decode_little 32 n hn

theorem block_step (n : Nat) (hn : n + 1 < 2^256) :
    increment (List.ofFn (counterBlock n)) = List.ofFn (counterBlock (n + 1)) := by
  rw [block_bytes, block_bytes]
  exact increment_little 32 n hn

end QRCS.RCS.Counter
