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
SCB-03. Arithmetic from SCB.lean shared by the allocation and transcript
proofs. No preflight commands or earlier registered exports are imported.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- Count full-buffer absorptions after n completed line copies. -/
def absorptions : Nat → Nat
  | 0 => 0
  | n + 1 => absorptions n + (if (n + 1) % 4096 = 0 then 1 else 0)

/-- Derive the checkpoint count from the condition in scb_fill_memory. -/
theorem countedAbsorptions (n : Nat) : absorptions n = n / 4096 := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [absorptions, ih]
    split
    next h => exact (Nat.succ_div_of_mod_eq_zero h).symm
    next h => rw [Nat.add_zero, Nat.succ_div_of_mod_ne_zero h]

/-- Each absorption processes the full workspace, repeated across c iterations. -/
theorem fullBufferBytes (m c : Nat) :
    c * absorptions (lineCount m) * workspace m = c * (4 * m) * workspace m := by
  have h : absorptions (lineCount m) = 4 * m := by
    rw [countedAbsorptions]
    exact Nat.mul_div_cancel_left (4 * m) (by decide : 0 < (4096 : Nat))
  rw [h]

/-- Each line contributes the position and the index as two eight-byte fields. -/
theorem indexTranscriptBytes (m : Nat) :
    lineCount m * (8 + 8) = 16 * lineCount m := by
  omega

/-- Peak live allocations when the buffer and the index table coexist. -/
theorem liveBuffers (m : Nat) :
    workspace m + lineCount m * 4 = 1114112 * m ∧
    workspace m + lineCount m * 8 = 1179648 * m := by
  unfold workspace lineCount
  omega

end QRCS.SCB.Model
