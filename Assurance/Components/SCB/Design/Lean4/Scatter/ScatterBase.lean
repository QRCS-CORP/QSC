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

/-!
SCB-02. Reuse the schedule definitions and arithmetic lemmas from SCB.lean.
The cost-accounting section and preflight report are outside this import.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- Number of bytes in the generation workspace for m MiB. -/
def workspace (m : Nat) : Nat := m * 1048576

/-- Number of 64-byte lines, arranged as 4096 rows and 4m lanes. -/
def lineCount (m : Nat) : Nat := 4096 * (4 * m)

/-- Changing the major dimension of a rectangular array. -/
def transposeIndex (rows lanes i : Nat) : Nat :=
  i / lanes + rows * (i % lanes)

/-- The scatter map takes only the public memory cost and position. -/
def scatter (m i : Nat) : Nat := transposeIndex 4096 (4 * m) i

/-- The inverse traversal reads a column-major position in row-major order. -/
def unscatter (m j : Nat) : Nat := transposeIndex (4 * m) 4096 j

/-- The computed line count uses all and only the allocated bytes. -/
theorem lineAccounting (m : Nat) :
    64 * lineCount m = workspace m ∧ workspace m / 64 = lineCount m := by
  unfold workspace lineCount
  omega

/-- Rectangular transposition stays in the flattened array. -/
theorem transposeRange (r k i : Nat) (hk : 0 < k) (hi : i < r * k) :
    transposeIndex r k i < r * k := by
  have hr : i / k < r := (Nat.div_lt_iff_lt_mul hk).2 hi
  have hl : (i % k).succ ≤ k := Nat.mod_lt i hk
  have bound := Nat.mul_le_mul_left r hl
  rw [Nat.mul_succ] at bound
  unfold transposeIndex
  calc
    i / k + r * (i % k) < r + r * (i % k) := Nat.add_lt_add_right hr _
    _ = r * (i % k) + r := Nat.add_comm _ _
    _ ≤ r * k := bound

/-- Transposition followed by the opposite transposition recovers the input. -/
theorem transposeInverse (r k i : Nat) (hr : 0 < r) (hk : 0 < k)
    (hi : i < r * k) :
    transposeIndex k r (transposeIndex r k i) = i := by
  have hq : i / k < r := (Nat.div_lt_iff_lt_mul hk).2 hi
  unfold transposeIndex
  rw [Nat.add_mul_mod_self_left, Nat.add_mul_div_left _ _ hr,
      Nat.mod_eq_of_lt hq, Nat.div_eq_of_lt hq, Nat.zero_add, Nat.mod_add_div]

/-- Two bounded inverse laws give bijectivity for each positive MiB count. -/
theorem scatterInverseLaws (m : Nat) (hm : 0 < m) :
    (∀ i : Nat, i < lineCount m →
      scatter m i < lineCount m ∧ unscatter m (scatter m i) = i) ∧
    (∀ j : Nat, j < lineCount m →
      unscatter m j < lineCount m ∧ scatter m (unscatter m j) = j) := by
  have hk : 0 < 4 * m := by omega
  have hr : 0 < (4096 : Nat) := by decide
  constructor
  · intro i hi
    exact ⟨transposeRange 4096 (4 * m) i hk hi, transposeInverse 4096 (4 * m) i hr hk hi⟩
  · intro j hj
    have he : lineCount m = 4 * m * 4096 := Nat.mul_comm 4096 (4 * m)
    rw [he] at hj
    constructor
    · rw [he]
      exact transposeRange (4 * m) 4096 j hr hj
    · exact transposeInverse (4 * m) 4096 j hk hr hj

/-- Every byte offset within a copied line is strictly below the buffer length. -/
theorem writeWithinWorkspace (m i off : Nat) (hm : 0 < m) (hi : i < lineCount m)
    (hoff : off < 64) : 64 * scatter m i + off < workspace m := by
  have hb := ((scatterInverseLaws m hm).1 i hi).1
  have hc := (lineAccounting m).1
  omega

end QRCS.SCB.Model
