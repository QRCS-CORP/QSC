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

import CsxProfile
import CsxBytes

/-! CSX-01. Word addition and byte stores after the mixing permutation. -/
set_option autoImplicit false
namespace QRCS.CSX.Model

/-- The original lanes are added once, after the final double round. -/
def outputWords (p : Profile) (s : State) : State := fun i => core p s i + s i

/-- Public output specification for the rest of the stream model. -/
def outputBlock (p : Profile) (s : State) : List Octet := serialize (outputWords p s)

theorem words_eq (p : Profile) (s : State) :
    outputWords p s = feedForward (iterations p) s := by
  funext i
  rw [outputWords, (core_exact p s).2.1]
  rfl

theorem word_value (p : Profile) (s : State) (i : Fin 16) :
    (outputWords p s i).toNat = ((core p s i).toNat + (s i).toNat) % 2^64 :=
  BitVec.toNat_add _ _

/-- A nonzero original word changes that output lane, including on wrap. -/
theorem word_same (p : Profile) (s : State) (i : Fin 16) :
    outputWords p s i = core p s i ↔ s i = 0 := by
  have cancel (x y : Word) : x + y = x ↔ y = 0 := by
    have t := BitVec.add_right_inj (x := y) (y := 0#64) x
    rw [BitVec.add_zero] at t
    exact t
  exact cancel (core p s i) (s i)

theorem output_witness (p : Profile) : ∃ s : State, outputWords p s ≠ core p s := by
  refine ⟨fun _ => 1, fun eq => ?_⟩
  have h : (1 : Word) = 0 := (word_same p (fun _ => 1) 0).mp (congrFun eq 0)
  contradiction

theorem byte_layout (p : Profile) (s : State) :
    (outputBlock p s).length = 128 ∧
    ∀ (i : Fin 16) (b : Fin 8),
      (outputBlock p s)[8 * i.val + b.val]? =
        some (leByte (core p s i + s i) b) ∧
      ((outputBlock p s)[8 * i.val + b.val]?).map BitVec.toNat =
        some ((((core p s i).toNat + (s i).toNat) % 2^64 / 256 ^ b.val) % 256) := by
  refine ⟨serialize_length _, fun i b => ?_⟩
  rw [outputBlock, serialize_get, Option.map_some, leByte_nat, word_value]
  exact ⟨rfl, rfl⟩

/-- Every output position belongs to exactly one word and byte within it. -/
theorem offset_exact (j : Fin 128) :
    ∃ (i : Fin 16) (b : Fin 8), 8*i.val + b.val = j.val ∧
      ∀ (k : Fin 16) (c : Fin 8), 8*k.val + c.val = j.val → k = i ∧ c = b := by
  refine ⟨⟨j.val / 8, by omega⟩, ⟨j.val % 8, by omega⟩, ?_, ?_⟩
  · dsimp only
    omega
  · intro k c h
    constructor <;> apply Fin.ext <;> dsimp only <;> omega

theorem boundary_cases :
    (0xffffffffffffffff : Word) + 1 = 0 ∧
    shiftOr (0x8000000000000000 : Word) 1 = 1 ∧
    shiftOr (1 : Word) 63 = 0x8000000000000000 ∧
    leWord 0x0706050403020100 = [0,1,2,3,4,5,6,7] := by decide

end QRCS.CSX.Model
