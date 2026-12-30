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

import Framing

/-!
QMAC-04. A fixed field offset changes only the constant coefficient.
Every coefficient used for message recovery is at a positive power.
-/

set_option autoImplicit false
open Polynomial

namespace QRCS.QMAC

/-- Field addition cancels two copies of the same binary coefficient vector. -/
theorem field_cancel (x : AdjoinRoot modulus) : x + x = 0 := by
  obtain ⟨b, rfl⟩ := block_bijection.2 x
  rw [encode, residue, ← map_add, ← bits_xor, Nat.xor_self, bits_zero, map_zero]

/-- The roots of this polynomial describe the event for a fixed difference. -/
noncomputable def offsetPoly (a b : Bytes) (z : AdjoinRoot modulus) :
    Polynomial (AdjoinRoot modulus) :=
  messagePoly a + messagePoly b - C z

/-- Distinct admitted messages differ at a positive power, independently of z. -/
theorem offset_ne (a b : Bytes) (z : AdjoinRoot modulus)
    (ha : a.length < 2^64) (hb : b.length < 2^64) (hne : a ≠ b) :
    offsetPoly a b z ≠ 0 := by
  intro hz
  apply hne
  apply polynomials_unique a b ha hb
  ext i
  by_cases hi : i = 0
  · rw [hi, messagePoly, messagePoly, blockPoly_zero, blockPoly_zero]
  · have hc := congrArg (fun p : Polynomial (AdjoinRoot modulus) => p.coeff i) hz
    rw [offsetPoly, coeff_sub, coeff_add, coeff_C_of_ne_zero hi, sub_zero, coeff_zero] at hc
    exact add_right_cancel (hc.trans (field_cancel _).symm)

/-- The bound uses the larger frame size and accommodates leading zero blocks. -/
theorem offset_degree (a b : Bytes) (z : AdjoinRoot modulus) (d : ℕ)
    (ha : (frame a).length ≤ d) (hb : (frame b).length ≤ d) :
    (offsetPoly a b z).natDegree ≤ d := by
  apply natDegree_le_iff_coeff_eq_zero.mpr
  intro i hi
  rw [offsetPoly, coeff_sub, coeff_add, coeff_C_of_ne_zero (by omega),
    messagePoly, messagePoly, blockPoly_above _ _ (lt_of_le_of_lt ha hi),
    blockPoly_above _ _ (lt_of_le_of_lt hb hi), add_zero, sub_zero]

/-- Evaluation at x realizes the specified difference exactly at a root. -/
theorem offset_root (a b : Bytes) (z x : AdjoinRoot modulus) :
    (offsetPoly a b z).IsRoot x ↔ (messagePoly a).eval x + (messagePoly b).eval x = z := by
  rw [IsRoot, offsetPoly, eval_sub, eval_add, eval_C, sub_eq_zero]

end QRCS.QMAC
