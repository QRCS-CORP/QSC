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

/-! RCS-02. Recover the logical round bytes from the two schedule layouts. -/

set_option autoImplicit false
namespace QRCS.RCS.Derivation
open QRCS.RCS.Model

/-- Load four bytes into a 32-bit word as in qsc_intutils_be8to32. -/
def loadBE (x : Fin 4 → Byte) : BitVec 32 :=
  (x 3).setWidth 32 ||| ((x 2).setWidth 32 <<< 8) |||
    ((x 1).setWidth 32 <<< 16) ||| ((x 0).setWidth 32 <<< 24)

/-- Select each successive output byte of qsc_intutils_be32to8. -/
def storeBE (w : BitVec 32) (r : Fin 4) : Byte :=
  (w >>> (8 * (3 - r.val))).setWidth 8

/-- The complete word load and byte store preserve all four byte positions. -/
theorem word_roundtrip (x : Fin 4 → Byte) (r : Fin 4) : storeBE (loadBE x) r = x r := by
  have h : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
  rcases h with h | h | h | h <;> subst r <;> apply BitVec.eq_of_getLsbD_eq <;> intro t ht <;>
    simp (disch := omega) [storeBE, loadBE, BitVec.getLsbD_of_ge]
  · simp [show ¬ (16 + t < 16) by omega, show 16 + t < 24 by omega]
  · simp [show ¬ (8 + t < 8) by omega, show 8 + t < 16 by omega, show 8 + t < 24 by omega]

/-- The fallback stores eight big-endian words per round and recovers
their bytes before preparing the bitplanes. -/
def scalarRound (buf : Nat → Byte) (i : Nat) : Block :=
  fun j =>
    let word := 8 * i + j.val / 4
    storeBE (loadBE (fun r => buf (4 * word + r.val))) ⟨j.val % 4, by omega⟩

/-- A raw 128-bit lane holds sixteen consecutive bytes in address order. -/
def lane (buf : Nat → Byte) (n : Nat) : Fin 16 → Byte := fun r => buf (16 * n + r.val)

/-- The vector schedule stores two consecutive lanes per round. -/
def vectorRound (buf : Nat → Byte) (i : Nat) : Block :=
  fun j => lane buf (2 * i + j.val / 16) ⟨j.val % 16, by omega⟩

/-- Both representations recover the same byte of the logical round key. -/
theorem stored_round (buf : Nat → Byte) (i : Nat) (j : Fin 32) :
    scalarRound buf i j = buf (32 * i + j.val) ∧ vectorRound buf i j = buf (32 * i + j.val) := by
  constructor
  · simp only [scalarRound, word_roundtrip]
    apply congrArg buf
    omega
  · simp only [vectorRound, lane]
    apply congrArg buf
    omega

end QRCS.RCS.Derivation
