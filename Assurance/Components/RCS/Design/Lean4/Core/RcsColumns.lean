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

/-! RCS-01. The column matrix acts independently on each four-byte column. -/

set_option autoImplicit false
namespace QRCS.RCS.Model

/-- The reference row with field coefficients 02, 03, 01, 01. -/
def mixRow (a b c d : Byte) : Byte :=
  xtime a ^^^ (xtime b ^^^ b) ^^^ c ^^^ d

/-- Rotate the row coefficients one place to the right per output byte. -/
def mixColumn (x : Column) : Column :=
  fun i => mixRow (x i) (x (i + 1)) (x (i + 2)) (x (i + 3))

private theorem exchange (a b c : Byte) :
    a ^^^ (b ^^^ c) = b ^^^ (a ^^^ c) := by
  rw [← BitVec.xor_assoc, BitVec.xor_comm a b, BitVec.xor_assoc]

private theorem cancel (a b : Byte) : a ^^^ (a ^^^ b) = b := by
  rw [← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

/-- Multiplication by X is linear, including reduction of the high bit. -/
private theorem xtime_xor (a b : Byte) :
    xtime (a ^^^ b) = xtime a ^^^ xtime b := by
  unfold xtime
  rw [BitVec.shiftLeft_xor_distrib, BitVec.msb_xor]
  cases a.msb <;> cases b.msb <;> simp [BitVec.xor_assoc, BitVec.xor_comm, exchange]

/-- The second power of the mixing matrix has just two nonzero coefficients
per row, 05 on the diagonal and 04 at the opposite position. -/
def mixSquare (x : Column) : Column :=
  fun i => x i ^^^ xtime (xtime (x i ^^^ x (i + 2)))

private theorem square_row (a b c d : Byte) :
    mixRow (mixRow a b c d) (mixRow b c d a) (mixRow c d a b) (mixRow d a b c) =
      a ^^^ xtime (xtime (a ^^^ c)) := by
  simp only [mixRow, xtime_xor, BitVec.xor_assoc, BitVec.xor_comm, exchange, cancel]

/-- Wraparound identities for the four cyclic positions in a column. -/
private theorem cyclic (i : Fin 4) :
    i + 1 + 1 = i + 2 ∧ i + 1 + 2 = i + 3 ∧ i + 1 + 3 = i ∧
    i + 2 + 1 = i + 3 ∧ i + 2 + 2 = i ∧ i + 2 + 3 = i + 1 ∧
    i + 3 + 1 = i ∧ i + 3 + 2 = i + 1 ∧ i + 3 + 3 = i + 2 := by
  revert i
  decide

theorem mix_twice (x : Column) : mixColumn (mixColumn x) = mixSquare x := by
  funext i
  obtain ⟨h11, h12, h13, h21, h22, h23, h31, h32, h33⟩ := cyclic i
  simp only [mixColumn, mixSquare, h11, h12, h13, h21, h22, h23, h31, h32, h33]
  exact square_row _ _ _ _

private theorem square_twice (x : Column) : mixSquare (mixSquare x) = x := by
  funext i
  have h22 := (cyclic i).2.2.2.2.1
  simp only [mixSquare, h22, xtime_xor, BitVec.xor_assoc, BitVec.xor_comm, exchange, cancel,
    BitVec.xor_self, BitVec.xor_zero]

/-- Apply the square and then the forward matrix to obtain its third power. -/
def unmixColumn (x : Column) : Column := mixColumn (mixSquare x)

/-- The fourth power is the identity. This gives the inverse in either order. -/
theorem column_inverse (x : Column) :
    unmixColumn (mixColumn x) = x ∧ mixColumn (unmixColumn x) = x := by
  constructor
  · rw [unmixColumn, ← mix_twice, mix_twice (mixColumn (mixColumn x)), mix_twice, square_twice]
  · rw [unmixColumn, mix_twice, square_twice]

end QRCS.RCS.Model
