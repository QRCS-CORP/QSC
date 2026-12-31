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

import FreshBase

/-! RCS-05. Adaptive left-or-right encryption on a uniform block tape. -/

set_option autoImplicit false
namespace QRCS.RCS.Fresh
open QRCS.RCS.Model QRCS.RCS.Counter
noncomputable section

/-- The visible ciphertext selects the next left-or-right query. -/
inductive View where
  | done (g : Bool)
  | ask (l r : List Byte) (next : List Byte → View)

/-- Equal shapes and a bound for every observable response history. -/
def FitsPad : ℕ → View → Prop
  | _, .done _ => True
  | n, .ask l r next =>
    l.length = r.length ∧ charge l.length ≤ n ∧
      ∀ x, x.length = l.length → FitsPad (n - charge l.length) (next x)

/-- Zero extension keeps the function total. All observed indices are in range. -/
def streamAt {σ : ℕ} (u : Fin σ → Block) (i : ℕ) : Block :=
  if hi : i < σ then u ⟨i, hi⟩ else fun _ => 0

/-- Each message consumes whole blocks, even when its last block is partial. -/
def see (P : ℕ → Block) (b : Bool) (offset : ℕ) : View → Bool
  | .done g => g
  | .ask l r next =>
    see P b (offset + charge l.length) (next (crypt P offset (if b then r else l)))

end
end QRCS.RCS.Fresh
