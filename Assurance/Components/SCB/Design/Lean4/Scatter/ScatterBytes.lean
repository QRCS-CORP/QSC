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

import ScatterBase

/-!
SCB-02. The 64-byte copies partition the workspace in one successful fill.
Bounds refer to byte offsets from the start of the allocated workspace.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- The exclusive end of a copy may equal the workspace length. -/
theorem write_interval (m i : Nat) (hm : 0 < m) (hi : i < lineCount m) :
    64 * scatter m i + 64 ≤ workspace m := by
  have last := writeWithinWorkspace m i 63 hm hi (by decide)
  omega

/-- Distinct steps of the same fill write disjoint half-open intervals. -/
theorem writes_disjoint (m i j : Nat) (hm : 0 < m)
    (hi : i < lineCount m) (hj : j < lineCount m) (hne : i ≠ j) :
    64 * scatter m i + 64 ≤ 64 * scatter m j ∨
    64 * scatter m j + 64 ≤ 64 * scatter m i := by
  have different : scatter m i ≠ scatter m j := by
    intro eq
    have inv := (scatterInverseLaws m hm).1
    exact hne ((inv i hi).2.symm.trans ((congrArg (unscatter m) eq).trans (inv j hj).2))
  omega

/-- Divide the byte offset by 64 and invert the destination line.
The remainder is the unique offset inside the corresponding copy. -/
theorem byte_unique (m b : Nat) (hm : 0 < m) (hb : b < workspace m) :
    ∃ i off : Nat, i < lineCount m ∧ off < 64 ∧ 64 * scatter m i + off = b ∧
      ∀ j k : Nat, j < lineCount m → k < 64 → 64 * scatter m j + k = b →
        j = i ∧ k = off := by
  have line : b / 64 < lineCount m := by
    have size := (lineAccounting m).1
    omega
  obtain ⟨inside, inverse⟩ := (scatterInverseLaws m hm).2 _ line
  refine ⟨unscatter m (b / 64), b % 64, inside, Nat.mod_lt _ (by decide), ?_, ?_⟩
  · rw [inverse, Nat.div_add_mod]
  · intro j k hj hk eq
    have dest : scatter m j = b / 64 := by omega
    exact ⟨((scatterInverseLaws m hm).1 j hj).2.symm.trans (congrArg (unscatter m) dest),
      by omega⟩

/-- Both supported size_t widths can represent the line count, workspace
length, last byte of each copy and the exclusive end of that copy. -/
theorem size_fits (m i bits : Nat) (hm : 0 < m) (hmax : m ≤ 128)
    (hi : i < lineCount m) (hw : bits = 32 ∨ bits = 64) :
    lineCount m < 2^bits ∧ workspace m < 2^bits ∧
    64 * scatter m i + 63 < 2^bits ∧ 64 * scatter m i + 64 < 2^bits := by
  have size : workspace m < 2^bits := by
    unfold workspace
    rcases hw with rfl | rfl <;> omega
  have total := (lineAccounting m).1
  have bound := write_interval m i hm hi
  omega

end QRCS.SCB.Model
