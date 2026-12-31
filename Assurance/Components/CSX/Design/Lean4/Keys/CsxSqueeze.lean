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

import CsxLoad

/-! CSX-02. The stream is arbitrary. Its positions count bytes of one cSHAKE invocation. -/
set_option autoImplicit false
namespace QRCS.CSX.KeyModel

abbrev Octets := Nat → Octet
abbrev Block := Fin 72 → Octet

/-- One call with nblocks = 1 consumes a full rate block, including its unused suffix. -/
def squeeze (s : Octets) (cursor : Nat) : Block × Nat :=
  (fun j => s (cursor + j.val), cursor + 72)

/-- The two memutils copies each read the first 64 bytes of the current buffer. -/
def readKey (buf : Block) : Key := fun i => buf ⟨i.val, by omega⟩

structure Slices where
  cipher : Key
  mac : Key
  consumed : Nat

def extract (s : Octets) : Slices :=
  let first := squeeze s 0
  let cpk := readKey first.1
  let second := squeeze s first.2
  ⟨cpk, readKey second.1, second.2⟩

/-- An independent specification using the two offsets in the flat stream. -/
def atOffset (s : Octets) (offset : Nat) : Key := fun i => s (offset + i.val)

theorem sliceValues (s : Octets) :
    extract s = ⟨atOffset s 0, atOffset s 72, 144⟩ := by rfl

theorem eachByte (s : Octets) (i : Fin 64) :
    (extract s).cipher i = s i.val ∧ (extract s).mac i = s (72 + i.val) := by
  simp [extract, readKey, squeeze]

/-- The reference material ends immediately after the last copied byte. -/
def material (s : Octets) : List Octet := List.ofFn (fun i : Fin 136 => s i.val)

theorem referenceSlices (s : Octets) :
    List.ofFn (extract s).cipher = (material s).take 64 ∧
    List.ofFn (extract s).mac = (material s).drop 72 := by
  unfold material
  constructor
  · apply List.ext_getElem
    · rw [List.length_ofFn, List.length_take, List.length_ofFn]
      decide
    intro i hi _
    rw [List.getElem_ofFn, (eachByte s _).1, List.getElem_take, List.getElem_ofFn]
  · apply List.ext_getElem
    · rw [List.length_ofFn, List.length_drop, List.length_ofFn]
    intro i hi _
    rw [List.getElem_ofFn, (eachByte s _).2, List.getElem_drop, List.getElem_ofFn]

/-- Equality on the two copied ranges is necessary and sufficient for equal extraction. -/
theorem usedOnly (s t : Octets) :
    extract s = extract t ↔
      ∀ j, j < 64 ∨ (72 ≤ j ∧ j < 136) → s j = t j := by
  constructor
  · intro h j hj
    rcases hj with h1 | h2
    · let i : Fin 64 := ⟨j, h1⟩
      exact (eachByte s i).1.symm.trans ((congrArg (fun v => v.cipher i) h).trans (eachByte t i).1)
    · let i : Fin 64 := ⟨j - 72, by omega⟩
      have hv : 72 + i.val = j := by dsimp [i]; omega
      have e := (eachByte s i).2.symm.trans ((congrArg (fun v => v.mac i) h).trans (eachByte t i).2)
      rwa [hv] at e
  · intro h
    have c : atOffset s 0 = atOffset t 0 := funext fun i => h (0 + i.val) (by omega)
    have m : atOffset s 72 = atOffset t 72 := funext fun i => h (72 + i.val) (by omega)
    rw [sliceValues, sliceValues, c, m]

/-- The two 8-byte tails do not belong to either key. -/
theorem positionBounds (i j : Fin 64) (b : Fin 8) :
    i.val < 64 + b.val ∧ 64 + b.val < 72 + j.val ∧
    72 + j.val < 136 + b.val ∧ 136 + b.val < 144 := by omega

/-- Increasing byte labels witness each endpoint. A constant stream can give equal keys. -/
theorem endpoints :
    let d := extract (fun i => BitVec.ofNat 8 i)
    d.cipher 0 = 0 ∧ d.cipher 63 = 63 ∧ d.mac 0 = 72 ∧ d.mac 63 = 135 ∧
    d.consumed = 144 ∧ ∃ s : Octets, (extract s).cipher = (extract s).mac := by
  exact ⟨rfl, rfl, rfl, rfl, rfl, fun _ => 0, rfl⟩

end QRCS.CSX.KeyModel
