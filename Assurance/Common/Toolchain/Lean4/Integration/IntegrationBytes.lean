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

import MacFinalBlock

/-! QSA-LEAN-12. Lossless byte transport and finite reads of a single cSHAKE stream. -/
set_option autoImplicit false
namespace QRCS.Integration
open QRCS.SCB QRCS.Keccak QRCS.SP800185

/-- The record models use eight-bit vectors. SP 800-185 uses Fin 256. -/
def wire (x : List (BitVec 8)) : Bytes := x.map BitVec.toFin

/-- Translate a complete state, in the very same byte order. -/
def stateBytes (s : Fin 200 → BitVec 8) : Lanes := fun i => (s i).toFin

theorem wire_len (x : List (BitVec 8)) : (wire x).length = x.length := by rw [wire, List.length_map]

theorem wire_cat (x y : List (BitVec 8)) : wire (x ++ y) = wire x ++ wire y :=
  List.map_append

theorem wire_zeros (n : Nat) : wire (List.replicate n 0) = List.replicate n 0 := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [List.replicate_succ, List.replicate_succ]
    exact congrArg (List.cons 0) ih

theorem wire_lookup (x : List (BitVec 8)) (i : Nat) :
    (wire x).getD i 0 = (x[i]?.getD 0).toFin := by
  rw [List.getD_eq_getElem?_getD, wire, List.getElem?_map]
  cases x[i]? <;> rfl

theorem wire_window (x : List (BitVec 8)) (start count : Nat) :
    wire ((x.drop start).take count) = ((wire x).drop start).take count := by
  apply List.ext_getElem
  · rw [wire_len, List.length_take, List.length_drop, List.length_take, List.length_drop, wire_len]
  · intro i _ _
    simp only [wire, List.getElem_map, List.getElem_take, List.getElem_drop]

theorem wire_word {n : Nat} (x : Fin n → BitVec 8) :
    wire (List.ofFn x) = List.ofFn (fun i => (x i).toFin) := by
  apply List.ext_getElem
  · rw [wire_len, List.length_ofFn, List.length_ofFn]
  · intro i _ _
    simp only [wire, List.getElem_map, List.getElem_ofFn]

theorem wire_take (x : List (BitVec 8)) (n : Nat) :
    wire (x.take n) = (wire x).take n := wire_window x 0 n

theorem wire_drop (x : List (BitVec 8)) (n : Nat) :
    wire (x.drop n) = (wire x).drop n := by
  apply List.ext_getElem
  · rw [wire_len, List.length_drop, List.length_drop, wire_len]
  · intro i _ _
    simp only [wire, List.getElem_map, List.getElem_drop]

/-- Carry the XOR before the permutation across the representation change. -/
theorem wire_mix (s : Fin 200 → BitVec 8) (x : List (BitVec 8)) :
    stateBytes (bitState (fun i => s i ^^^ x[i.val]?.getD 0)) =
      fixed 24 (fun i => xorByte (stateBytes s i) ((wire x).getD i.val 0)) := by
  have eq : (fun i : Fin 200 => (s i ^^^ x[i.val]?.getD 0).toFin) =
      (fun i => xorByte (stateBytes s i) ((wire x).getD i.val 0)) := by
    funext i
    rw [wire_lookup]
    rfl
  exact congrArg (fixed 24) eq

/-- Only rates 136 and 72 occur in the two authenticated cipher families. -/
def modeAt (r : Nat) : XofMode := if r = 136 then .shake256 else .qsc512

/-- A functional random access view of a single prefix-consistent output. -/
def readStream (p : XofMode) (key name custom : Bytes) (i : Nat) : BitVec 8 :=
  BitVec.ofFin ((cshake p key name custom (i + 1)).getD i 0)

private theorem readAt (x : Bytes) (i : Nat) (hi : i < x.length) :
    x.getD i 0 = x[i] := by
  rw [List.getD_eq_getElem?_getD, List.getD_getElem?, dite_eq_left hi]

/-- Include skipped bytes in the single finite response. -/
theorem stream_window (p : XofMode) (key name custom : Bytes) (start count n : Nat)
    (h : start + count ≤ n) :
    wire (List.ofFn (fun i : Fin count => readStream p key name custom (start + i.val))) =
      ((cshake p key name custom n).drop start).take count := by
  have hl := (csOutput p key name custom 0 n).1
  rw [wire_word]
  apply List.ext_getElem
  · rw [List.length_ofFn, List.length_take, List.length_drop, hl, Nat.min_eq_left (by omega)]
  · intro i hi _
    rw [List.length_ofFn] at hi
    rw [List.getElem_ofFn, List.getElem_take, List.getElem_drop]
    have h₁ := (csOutput p key name custom (start + i + 1) n).2.1 (by omega)
    have h₂ : start + i < ((cshake p key name custom n).take (start + i + 1)).length := by
      rw [List.length_take, hl]
      omega
    change (cshake p key name custom (start + i + 1)).getD (start + i) 0 = _
    rw [← h₁, readAt _ _ h₂, List.getElem_take]

end QRCS.Integration
