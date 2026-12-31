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

import CsxMix

/-! CSX-01. Scalar little-endian output at offsets 0, 8, …, 120. -/
set_option autoImplicit false
namespace QRCS.CSX.Model

/-- The unsigned shift and low-byte conversion in qsc_intutils_le64to8. -/
def leByte (w : Word) (b : Fin 8) : Octet :=
  (w >>> (8 * b.val)).setWidth 8

theorem leByte_nat (w : Word) (b : Fin 8) :
    (leByte w b).toNat = (w.toNat / 256 ^ b.val) % 256 := by
  rw [leByte, BitVec.toNat_setWidth, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow,
    Nat.pow_mul]

def leWord (w : Word) : List Octet := List.ofFn (leByte w)

/-- Concatenate the sixteen stores in increasing lane order. -/
def serialize (s : State) : List Octet := (List.ofFn s).flatMap leWord

private theorem bytes_length (ws : List Word) :
    (ws.flatMap leWord).length = 8 * ws.length := by
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    rw [List.flatMap_cons, List.length_append, ih, leWord, List.length_ofFn, List.length_cons]
    omega

theorem serialize_length (s : State) : (serialize s).length = 128 := by
  rw [serialize, bytes_length, List.length_ofFn]

private theorem bytes_get (ws : List Word) (i : Nat) (b : Fin 8) :
    (ws.flatMap leWord)[8 * i + b.val]? = ws[i]?.map (fun w => leByte w b) := by
  induction ws generalizing i with
  | nil => simp
  | cons w ws ih =>
    rw [List.flatMap_cons]
    have len : (leWord w).length = 8 := List.length_ofFn
    cases i with
    | zero =>
      rw [Nat.mul_zero, Nat.zero_add, List.getElem?_append_left (by omega),
        leWord, List.getElem?_ofFn, dite_eq_left b.isLt]
      rfl
    | succ i =>
      rw [List.getElem?_append_right (by omega), len,
        show 8 * (i + 1) + b.val - 8 = 8 * i + b.val by omega, ih]
      rfl

theorem serialize_get (s : State) (i : Fin 16) (b : Fin 8) :
    (serialize s)[8 * i.val + b.val]? = some (leByte (s i) b) := by
  rw [serialize, bytes_get, List.getElem?_ofFn, dite_eq_left i.isLt]
  rfl

/-- Read a little-endian store as an unsigned integer. -/
def decodeLE : List Octet → Nat
  | [] => 0
  | x :: xs => x.toNat + 256 * decodeLE xs

private theorem read_digits (n v : Nat) (bound : v < 256 ^ n) :
    decodeLE (List.ofFn (fun b : Fin n => BitVec.ofNat 8 (v / 256 ^ b.val))) = v := by
  induction n generalizing v with
  | zero =>
    rw [List.ofFn_zero, decodeLE]
    rw [Nat.pow_zero] at bound
    omega
  | succ n ih =>
    have tail : v / 256 < 256 ^ n := by
      rw [Nat.pow_succ] at bound
      omega
    rw [List.ofFn_succ, decodeLE]
    simp only [Fin.val_succ, Fin.val_zero, Nat.pow_zero, Nat.div_one, BitVec.toNat_ofNat,
      (show ∀ k : Nat, 256 ^ (k + 1) = 256 * 256 ^ k from fun _ => Nat.pow_succ'), ← Nat.div_div_eq_div_mul]
    rw [ih _ tail]
    exact Nat.mod_add_div v 256

theorem leWord_decode (w : Word) : decodeLE (leWord w) = w.toNat := by
  have eq : leByte w = fun b : Fin 8 => BitVec.ofNat 8 (w.toNat / 256 ^ b.val) := by
    funext b
    apply BitVec.eq_of_toNat_eq
    rw [leByte_nat, BitVec.toNat_ofNat]
  rw [leWord, eq]
  exact read_digits 8 w.toNat w.isLt

end QRCS.CSX.Model
