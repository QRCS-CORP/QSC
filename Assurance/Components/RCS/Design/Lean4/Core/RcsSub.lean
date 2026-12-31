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

/-! RCS-01. Concrete Rijndael byte substitution and its inverse. -/

set_option autoImplicit false
namespace QRCS.RCS.Model

/-- Shift and add one bit at a time, reducing the multiplicand modulo 0x11b. -/
private def mulSteps (a b : Byte) : Nat → Byte
  | 0 => 0
  | n + 1 => (if b.getLsbD 0 then a else 0) ^^^ mulSteps (xtime a) (b >>> 1) n

/-- Multiply in the Rijndael byte field. -/
def byteMul (a b : Byte) : Byte := mulSteps a b 8

/-- The fixed addition chain 1, 2, 3, 6, 7, 14, 15, 30, 60, 120, 127, 254
computes the reference exponent. Zero maps to zero. -/
def fieldInv (x : Byte) : Byte :=
  let x2 := byteMul x x
  let x3 := byteMul x2 x
  let x6 := byteMul x3 x3
  let x7 := byteMul x6 x
  let x14 := byteMul x7 x7
  let x15 := byteMul x14 x
  let x30 := byteMul x15 x15
  let x60 := byteMul x30 x30
  let x120 := byteMul x60 x60
  let x127 := byteMul x120 x7
  byteMul x127 x127

/-- Rijndael affine output, with the rotations applied to the same byte. -/
def affine (x : Byte) : Byte :=
  x ^^^ x.rotateLeft 1 ^^^ x.rotateLeft 2 ^^^ x.rotateLeft 3 ^^^ x.rotateLeft 4 ^^^ 0x63

/-- Inverse affine map including the translated constant. -/
def unaffine (x : Byte) : Byte :=
  x.rotateLeft 1 ^^^ x.rotateLeft 3 ^^^ x.rotateLeft 6 ^^^ 0x05

/-- The forward byte expression from the frozen reference. -/
def subByte (x : Byte) : Byte := affine (fieldInv x)

/-- Undo the output map before applying field inversion again. -/
def unsubByte (x : Byte) : Byte := fieldInv (unaffine x)

set_option maxHeartbeats 5000000 in
private theorem inversion_involutive : ∀ x : Byte, fieldInv (fieldInv x) = x := by
  decide +kernel

set_option maxHeartbeats 1000000 in
private theorem affine_inverse : ∀ x : Byte, unaffine (affine x) = x ∧ affine (unaffine x) = x := by
  decide +kernel

/-- The two byte substitutions cancel in either order, including at zero. -/
theorem byte_inverse (x : Byte) : unsubByte (subByte x) = x ∧ subByte (unsubByte x) = x := by
  unfold unsubByte subByte
  constructor
  · rw [(affine_inverse (fieldInv x)).1, inversion_involutive]
  · rw [inversion_involutive, (affine_inverse x).2]

end QRCS.RCS.Model
