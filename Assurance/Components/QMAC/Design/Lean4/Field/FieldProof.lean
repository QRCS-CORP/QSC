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

import Convolution
import Reduction
import Criterion
import Address

/-!
QMAC-01. Connect the shift-and-XOR model to ring multiplication before
using that connection to prove the quotient is a field.
-/

set_option autoImplicit false
set_option exponentiation.threshold 512
open Polynomial
namespace QRCS.QMAC

/-- Multiplication in the quotient ring, independent of irreducibility. -/
theorem residue_product (a b : ℕ) (hb : b < 2^256) :
    residue (product a b) = residue a * residue b := by
  rw [product, reduce_residue, residue, bits_carryless 256 a b hb, map_mul]
  rfl

/-- A chain of k reduced squares lifts to an exact power in the quotient. -/
theorem residue_squares (k a : ℕ) (ha : a < 2^256) :
    residue (squares k a) = (residue a) ^ (2^k : ℕ) := by
  induction k generalizing a with
  | zero => rw [squares, Nat.pow_zero, pow_one]
  | succ k ih =>
    rw [squares, ih _ (product_lt a a ha), residue_product a a ha, ← sq, Nat.pow_succ', pow_mul]

theorem residue_two : residue 2 = AdjoinRoot.mk modulus X := by
  have e : bits 2 = X := by simpa using bits_pow 1
  rw [residue, e]

/-- The kernel-checked half chain identifies the residue of X^(2^128). -/
theorem half_power : (AdjoinRoot.mk modulus X) ^ (2^128 : ℕ) = residue halfway := by
  rw [← residue_two, ← residue_squares 128 2 (by decide), first128]

/-- The second half of the chain returns to the initial indeterminate. -/
theorem full_power : (AdjoinRoot.mk modulus X) ^ (2^256 : ℕ) = AdjoinRoot.mk modulus X := by
  rw [show (2^256 : ℕ) = 2^128 * 2^128 by decide, pow_mul, half_power,
      ← residue_squares 128 halfway (by decide), last128, residue_two]

/-- The half-chain difference is a unit. This uses no division in the quotient. -/
theorem half_inverse :
    ((AdjoinRoot.mk modulus X) ^ (2^128 : ℕ) + AdjoinRoot.mk modulus X) * residue witness = 1 := by
  rw [half_power, ← residue_two]
  have add : residue halfway + residue 2 = residue (halfway ^^^ 2) := by
    rw [residue, residue, residue, bits_xor, map_add]
  rw [add, ← residue_product _ witness (by decide), inverseCheck, residue, bits_one, map_one]

/-- Apply the proven finite-field criterion to the exact degree and witnesses. -/
theorem irreducible_modulus : Irreducible modulus :=
  certified modulus (natDegree_eq_of_degree_eq_some degree_modulus)
    full_power ⟨residue witness, half_inverse⟩

/-- Interpret a QMAC block in the quotient by the stated modulus. -/
noncomputable def encode (b : Block) : AdjoinRoot modulus := residue (unpack b).val

/-- The field has exactly the required number of elements. -/
theorem order_field : Nat.card (AdjoinRoot modulus) = 2^256 := by
  rw [← Nat.card_congr (Equiv.ofBijective _ canonical), Nat.card_fin]

theorem block_bijection : Function.Bijective encode := by
  have hu : Function.Bijective unpack :=
    ⟨Function.LeftInverse.injective pack_unpack, Function.RightInverse.surjective unpack_pack⟩
  exact canonical.comp hu

/-- Carryless multiplication followed by two folds and an exact 32-byte write. -/
def mulBlock (a b : Block) : Block :=
  pack ⟨product (unpack a).val (unpack b).val, product_lt _ _ (unpack a).isLt⟩

theorem mulBlock_correct (a b : Block) :
    encode (mulBlock a b) = encode a * encode b := by
  rw [encode, mulBlock, unpack_pack]
  exact residue_product _ _ (unpack b).isLt

end QRCS.QMAC
