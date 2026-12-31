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

/-! CSX-03. One call to the counter transform, including a possible short last block. -/

set_option autoImplicit false
namespace QRCS.CSX.Counter

/-- Exact pad bytes, block inputs and successor. No unused bytes are carried forward. -/
structure Draw where
  data : List Byte
  trace : List Nat
  next : Nat

/-- Use the current counter, consume at most 128 bytes, then advance once.
The internal base case makes no further request. A final partial block discards its suffix. -/
def draw (P : Nat → Block) (start n : Nat) : Draw :=
  if n = 0 then ⟨[], [], start⟩
  else
    let rest := draw P (start + 1) (n - 128)
    ⟨(List.ofFn (P start)).take n ++ rest.data, start :: rest.trace, rest.next⟩
termination_by n
decreasing_by omega

/-- Each nonempty iteration charges the whole block it reads. -/
private theorem charge_step (n : Nat) (hn : n ≠ 0) :
    charge n = charge (n - 128) + 1 := by
  rw [charge_ceil, charge_ceil]
  omega

/-- The counter trace consists exactly of consecutive block inputs starting at start. -/
theorem draw_spec (P : Nat → Block) (start n : Nat) :
    (draw P start n).data.length = n ∧
    (draw P start n).trace = List.range' start (charge n) ∧
    (draw P start n).trace.length = charge n ∧
    (draw P start n).next = start + charge n := by
  induction n using Nat.strongRecOn generalizing start with
  | ind n ih =>
    rw [draw]
    split
    · subst n
      simp [charge]
    · rename_i hn
      obtain ⟨len, trace, count, next⟩ := ih (n - 128) (by omega) (start + 1)
      dsimp only
      rw [List.length_append, List.length_take, List.length_ofFn, len, List.length_cons,
        count, trace, next, charge_step n hn, List.range'_succ]
      exact ⟨by omega, rfl, rfl, by omega⟩

/-- Position i reads the corresponding byte of the block at offset floor(i / 128). -/
theorem pad_byte (P : Nat → Block) (start n i : Nat) (hi : i < n) :
    (draw P start n).data[i]? = some (P (start + i / 128) ⟨i % 128, by omega⟩) := by
  induction n using Nat.strongRecOn generalizing start i with
  | ind n ih =>
    rw [draw, ite_eq_right (show n ≠ 0 by omega)]
    dsimp only
    have len : ((List.ofFn (P start)).take n).length = min n 128 := by
      rw [List.length_take, List.length_ofFn]
    by_cases h : i < 128
    · rw [List.getElem?_append_left (by rw [len]; omega), List.getElem?_take,
          ite_eq_left hi, List.getElem?_ofFn, dite_eq_left h, Nat.div_eq_of_lt h,
          Nat.add_zero]
      simp only [Nat.mod_eq_of_lt h]
    · rw [List.getElem?_append_right (by rw [len]; omega), len, Nat.min_eq_right (by omega),
          ih (n - 128) (by omega) (start + 1) (i - 128) (by omega)]
      have block : start + 1 + (i - 128) / 128 = start + i / 128 := by omega
      have offset : (i - 128) % 128 = i % 128 := by omega
      rw [block]
      simp only [offset]

/-- XOR the input and the exact prefix produced for this call. -/
def crypt (P : Nat → Block) (start : Nat) (xs : List Byte) : List Byte :=
  List.zipWith (fun x y => x ^^^ y) xs (draw P start xs.length).data

theorem crypt_length (P : Nat → Block) (start : Nat) (xs : List Byte) :
    (crypt P start xs).length = xs.length := by
  rw [crypt, List.length_zipWith, (draw_spec P start xs.length).1, Nat.min_self]

/-- Matching initial counters and matching pad functions recover the entire input. -/
theorem crypt_twice (P : Nat → Block) (start : Nat) (xs : List Byte) :
    crypt P start (crypt P start xs) = xs := by
  apply List.ext_getElem
  · rw [crypt_length, crypt_length]
  · intro i _ _
    simp only [crypt, List.getElem_zipWith, List.length_zipWith, (draw_spec _ _ _).1,
      Nat.min_self, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

end QRCS.CSX.Counter
