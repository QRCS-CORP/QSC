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

/-! CSX-03. One whole counter value per block, including any nonempty tail. -/

set_option autoImplicit false
namespace QRCS.CSX.Counter

/-- The quotient and remainder expression in csx_transform_valid. -/
def charge (n : Nat) : Nat := n / 128 + if n % 128 = 0 then 0 else 1

theorem charge_ceil (n : Nat) : charge n = (n + 127) / 128 := by
  unfold charge
  split <;> omega

theorem charge_le (n : Nat) : charge n ≤ n := by
  rw [charge_ceil]
  omega

theorem charge_zero (n : Nat) : charge n = 0 ↔ n = 0 := by
  rw [charge_ceil]
  omega

abbrev Word := BitVec 64
abbrev Byte := BitVec 8
abbrev Block := Fin 128 → Byte

inductive Host where
  | w32
  | w64

def sizeMax : Host → Nat
  | .w32 => 2^32 - 1
  | .w64 => 2^64 - 1

/-- Unsigned counter value and total payload bytes on entry. -/
structure Cursor where
  nonce : Nat
  total : Nat

/-- Payload size, checkpoint flag and observed KMAC position at entry. -/
structure Request where
  n : Nat
  checkpoint : Bool
  position : Nat

def advance (c : Cursor) (a : Request) : Cursor :=
  ⟨c.nonce + charge a.n, c.total + a.n⟩

end QRCS.CSX.Counter
