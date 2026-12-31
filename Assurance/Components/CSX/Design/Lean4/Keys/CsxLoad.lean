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

/-! CSX-02. State construction for the two authenticated CSX-512 profiles. -/
set_option autoImplicit false

namespace QRCS.CSX.KeyModel

abbrev Octet := BitVec 8
abbrev Word := BitVec 64
abbrev State := Fin 16 → Word
abbrev Key := Fin 64 → Octet
abbrev Nonce := Fin 16 → Octet

/-- Fixed csx_info in csx.c. The effective derivation name is a different input. -/
def codeBytes : List Octet :=
  [67, 83, 88, 53, 49, 50, 32, 75, 77, 65, 67, 32, 97, 117, 116, 104,
   101, 110, 116, 105, 99, 97, 116, 105, 111, 110, 32, 118, 101, 114, 46, 32,
   49, 99, 32, 67, 69, 88, 43, 43, 32, 108, 105, 98, 114, 97, 114, 121]

def csxInfo (i : Fin 48) : Octet := codeBytes[i.val]'i.isLt

/-- Unsigned widening and the seven successive shifts in qsc_intutils_le8to64. -/
def loadLE (x : Fin 8 → Octet) : Word :=
  (x 0).setWidth 64 ||| ((x 1).setWidth 64 <<< 8) |||
    ((x 2).setWidth 64 <<< 16) ||| ((x 3).setWidth 64 <<< 24) |||
    ((x 4).setWidth 64 <<< 32) ||| ((x 5).setWidth 64 <<< 40) |||
    ((x 6).setWidth 64 <<< 48) ||| ((x 7).setWidth 64 <<< 56)

/-- Byte at increasing address offset in the little-endian representation. -/
def byteAt (w : Word) (b : Fin 8) : Octet := (w >>> (8 * b.val)).setWidth 8

theorem loadLE_byte (x : Fin 8 → Octet) (b : Fin 8) :
    byteAt (loadLE x) b = x b := by
  have hb : b = 0 ∨ b = 1 ∨ b = 2 ∨ b = 3 ∨ b = 4 ∨ b = 5 ∨ b = 6 ∨ b = 7 := by omega
  rcases hb with h | h | h | h | h | h | h | h <;> subst b <;>
    apply BitVec.eq_of_getLsbD_eq <;> intro t ht <;>
    simp (disch := omega) [byteAt, loadLE, BitVec.getLsbD_of_ge, decide_eq_true, decide_eq_false]
  all_goals
    congr 1
    omega

/-- Four contiguous copies into a little-endian state, in address order. -/
def copyByte (k : Key) (nonce : Nonce) (i : Fin 128) : Octet :=
  if h₀ : i.val < 64 then k ⟨i.val, h₀⟩
  else if h₁ : i.val < 96 then csxInfo ⟨i.val - 64, by omega⟩
  else if h₂ : i.val < 112 then nonce ⟨i.val - 96, by omega⟩
  else csxInfo ⟨32 + (i.val - 112), by omega⟩

/-- Source argument of each portable load, indexed by lane and byte in that lane. -/
def loadSource (k : Key) (nonce : Nonce) (i : Fin 16) (b : Fin 8) : Octet :=
  if h₀ : i.val < 8 then k ⟨8 * i.val + b.val, by omega⟩
  else if h₁ : i.val < 12 then csxInfo ⟨8 * (i.val - 8) + b.val, by omega⟩
  else if h₂ : i.val < 14 then nonce ⟨8 * (i.val - 12) + b.val, by omega⟩
  else csxInfo ⟨32 + 8 * (i.val - 14) + b.val, by omega⟩

/-- The sixteen portable loads in csx_load_key. -/
def loadKey (k : Key) (nonce : Nonce) : State := fun i => loadLE (loadSource k nonce i)

/-- Each byte of the portable word array equals its counterpart in the copy branch. -/
theorem loadKey_copy (k : Key) (nonce : Nonce) (i : Fin 16) (b : Fin 8) :
    byteAt (loadKey k nonce i) b = copyByte k nonce ⟨8 * i.val + b.val, by omega⟩ := by
  rw [loadKey, loadLE_byte]
  by_cases h : i.val < 8
  · simp (disch := omega) [loadSource, copyByte, h, dite_eq_left]
  by_cases h' : i.val < 12
  · simp (disch := omega) [loadSource, copyByte, h, h', dite_eq_left, dite_eq_right]
    apply congrArg csxInfo
    apply Fin.ext
    dsimp
    omega
  by_cases h'' : i.val < 14
  · simp (disch := omega) [loadSource, copyByte, h, h', h'', dite_eq_left, dite_eq_right]
    apply congrArg nonce
    apply Fin.ext
    dsimp
    omega
  · simp (disch := omega) [loadSource, copyByte, h, h', h'', dite_eq_right]
    apply congrArg csxInfo
    apply Fin.ext
    dsimp
    omega

/-- Key words 0–7, fixed words 8–11, counter words 12–13 and fixed words 14–15. -/
def Layout (s : State) (k : Key) (nonce : Nonce) : Prop :=
  (∀ (i : Fin 8) (b : Fin 8), byteAt (s ⟨i.val, by omega⟩) b =
    k ⟨8 * i.val + b.val, by omega⟩) ∧
  (∀ (i : Fin 4) (b : Fin 8), byteAt (s ⟨8 + i.val, by omega⟩) b =
    csxInfo ⟨8 * i.val + b.val, by omega⟩) ∧
  (∀ (i : Fin 2) (b : Fin 8), byteAt (s ⟨12 + i.val, by omega⟩) b =
    nonce ⟨8 * i.val + b.val, by omega⟩) ∧
  (∀ (i : Fin 2) (b : Fin 8), byteAt (s ⟨14 + i.val, by omega⟩) b =
    csxInfo ⟨32 + 8 * i.val + b.val, by omega⟩)

theorem loadKey_exact (k : Key) (nonce : Nonce) : Layout (loadKey k nonce) k nonce := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> intro i b <;>
    simp (disch := omega) [loadKey, loadLE_byte, loadSource, dite_eq_left, dite_eq_right]

end QRCS.CSX.KeyModel
