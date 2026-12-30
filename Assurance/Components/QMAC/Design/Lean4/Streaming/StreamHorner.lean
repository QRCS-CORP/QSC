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

import BlockPoly

/-!
QMAC-03. Interpret the block operations of the streaming state in the
verified QMAC field. The fold uses the QMAC-01 block multiplier, and the
polynomial uses the ordered positive powers from QMAC-02.
-/

set_option autoImplicit false
open Polynomial

namespace QRCS.QMAC

/-- The all-zero accumulator at initialization. -/
def zeroBlock : Block := pack ⟨0, Nat.two_pow_pos _⟩

/-- Exclusive-or on two 256-bit words with exact little-endian serialization. -/
def xorBlock (a b : Block) : Block :=
  pack ⟨(unpack a).val ^^^ (unpack b).val,
    Nat.xor_lt_two_pow (unpack a).isLt (unpack b).isLt⟩

/-- XOR the current block into the accumulator and multiply by H. -/
def absorb (h y b : Block) : Block := mulBlock h (xorBlock y b)

theorem encode_zeroBlock : encode zeroBlock = 0 := by
  rw [encode, zeroBlock, unpack_pack]
  change AdjoinRoot.mk modulus (bits 0) = 0
  rw [bits_zero, map_zero]

/-- Under the block encoding, XOR realizes addition in the quotient field. -/
theorem encode_xor (a b : Block) : encode (xorBlock a b) = encode a + encode b := by
  rw [encode, xorBlock, unpack_pack]
  change AdjoinRoot.mk modulus (bits ((unpack a).val ^^^ (unpack b).val)) = _
  rw [bits_xor, map_add]
  rfl

/-- The block update has the stated Horner recurrence over the field. -/
theorem encode_absorb (h y b : Block) :
    encode (absorb h y b) = (encode y + encode b) * encode h := by
  rw [absorb, mulBlock_correct, encode_xor, mul_comm]

/-- With any starting accumulator, a sequence of k blocks multiplies that
accumulator by H^k and adds the evaluation of its block polynomial. -/
theorem horner_acc (h y : Block) (bs : List Block) :
    encode (bs.foldl (absorb h) y) =
      encode y * (encode h)^bs.length + (blockPoly bs).eval (encode h) := by
  induction bs generalizing y with
  | nil => rw [List.foldl_nil, List.length_nil, pow_zero, mul_one, blockPoly, eval_zero, add_zero]
  | cons b bs ih =>
    rw [List.foldl_cons, ih, encode_absorb, List.length_cons, blockPoly, eval_add,
      eval_monomial, pow_succ', mul_assoc, add_mul, add_assoc]

/-- Starting at zero leaves exactly the evaluation of the block polynomial. -/
theorem horner_zero (h : Block) (bs : List Block) :
    encode (bs.foldl (absorb h) zeroBlock) = (blockPoly bs).eval (encode h) := by
  rw [horner_acc, encode_zeroBlock, zero_mul, zero_add]

end QRCS.QMAC
