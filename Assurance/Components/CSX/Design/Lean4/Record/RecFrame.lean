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

import RecBase

/-! CSX-04. The authenticated bytes for a fixed public sequence of calls. -/

set_option autoImplicit false
namespace QRCS.CSX.Record
open QRCS.CSX.Counter

/-- Emit exactly size bytes, least significant byte first. -/
def little : Nat → Nat → List Byte
  | 0, _ => []
  | size + 1, value => BitVec.ofNat 8 value :: little size (value / 256)

/-- The unsigned value of a little-endian sequence of bytes. -/
def decode : List Byte → Nat
  | [] => 0
  | x :: xs => x.toNat + 256 * decode xs

theorem little_length (size value : Nat) : (little size value).length = size := by
  induction size generalizing value with
  | zero => rfl
  | succ k ih => rw [little, List.length_cons, ih]

theorem decode_little (size value : Nat) (h : value < 256 ^ size) :
    decode (little size value) = value := by
  induction size generalizing value with
  | zero => simp only [Nat.pow_zero] at h; rw [little, decode]; omega
  | succ k ih =>
    rw [Nat.pow_succ] at h
    rw [little, decode, ih _ (by omega), BitVec.toNat_ofNat]
    change value % 256 + 256 * (value / 256) = value
    omega

/-- Byte at a fixed offset of a little-endian encoding. -/
private theorem little_at (n v i : Nat) (h : i < (little n v).length) :
    (little n v)[i] = BitVec.ofNat 8 (v / 256 ^ i) := by
  induction n generalizing v i with
  | zero => simp [little] at h
  | succ n ih =>
    cases i with
    | zero => simp [little]
    | succ i =>
      simp only [little, List.getElem_cons_succ]
      rw [ih, Nat.div_div_eq_div_mul, Nat.pow_succ, Nat.mul_comm 256]

/-- Discarding higher words before extracting one of the low eight bytes is exact. -/
private theorem limb_byte (v j : Nat) (h : j < 8) :
    (v % 2^64 / 256^j) % 256 = (v / 256^j) % 256 := by
  have eq : 2^64 = 256^j * 256^(8-j) := by
    rw [← Nat.pow_add, show j + (8-j) = 8 by omega]
  have dvd : 256 ∣ 256^(8-j) := by
    rw [show 8 - j = (7-j) + 1 by omega, Nat.pow_succ]
    exact Nat.dvd_mul_left _ _
  rw [eq, Nat.mod_mul_right_div_self, Nat.mod_mod_of_dvd _ dvd]

/-- The counter bytes in the authenticated frame match the two pre-increment
    words supplying the CSX-03 pad, including low-word carries. -/
theorem nonce_exact (v : Nat) : List.ofFn (nonceBytes v) = little 16 v := by
  apply List.ext_getElem
  · rw [List.length_ofFn, little_length]
  intro i hi _
  rw [List.length_ofFn] at hi
  rw [List.getElem_ofFn, little_at]
  apply BitVec.eq_of_toNat_eq
  simp only [nonceBytes, Pinned.leByte, BitVec.toNat_setWidth, BitVec.toNat_ushiftRight,
    Nat.shiftRight_eq_div_pow, Nat.pow_mul, BitVec.toNat_ofNat]
  change ((if i < 8 then v else v / 2^64) % 2^64 / 256^(i%8)) % 256 = (v / 256^i) % 256
  rw [limb_byte _ _ (by omega)]
  by_cases h : i < 8
  · rw [ite_eq_left h, Nat.mod_eq_of_lt h]
  · rw [ite_eq_right h, Nat.div_div_eq_div_mul, show 2^64 = 256^8 by decide, ← Nat.pow_add,
        show 8 + i%8 = i by omega]

/-- Checkpoints encode the cumulative payload total after the current call. -/
def suffix (c : Cursor) : List Byte := little 8 c.total

theorem suffix_exact (c : Cursor) (ht : c.total < 2^64 - 1) :
    (suffix c).length = 8 ∧ decode (suffix c) = c.total := by
  exact ⟨little_length _ _, decode_little _ _ (by omega)⟩

/-- Chunk bytes in an authenticated transcript are ciphertext, excluding the tag. -/
inductive Event where
  | aad (body : List Byte)
  | chunk (body : List Byte) (finalize : Bool)
  deriving DecidableEq

/-- The externally fixed or authenticated schedule carries boundaries and checkpoint flags. -/
inductive Shape where
  | aad (n : Nat)
  | chunk (n : Nat) (finalize : Bool)
  deriving DecidableEq

def shape : Event → Shape
  | .aad b => .aad b.length
  | .chunk b f => .chunk b.length f

/-- Only payloads advance the cursor. The entry KMAC position has no role in the increment. -/
def stepCursor (c : Cursor) : Event → Cursor
  | .aad _ => c
  | .chunk b f => advance c ⟨b.length, f, 0⟩

/-- Empty AAD contributes no bytes. Admitted chunks are nonempty and start with the entry counter. -/
def frame (c : Cursor) : Event → List Byte
  | .aad b => if b.isEmpty then [] else b ++ little 4 b.length
  | .chunk b f => little 16 c.nonce ++ b ++
      (if f then suffix (stepCursor c (.chunk b f)) else [])

/-- Finalization boundaries are explicit in the schedule. No tag is reabsorbed. -/
def transcript (c : Cursor) : List Event → List Byte
  | [] => []
  | e :: es => frame c e ++ transcript (stepCursor c e) es

end QRCS.CSX.Record
