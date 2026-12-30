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

import FieldProof
import Limbs

/-!
QSA-LEAN-01, QMAC-01. Exact field representation and arithmetic.
Every byte block is admitted. There is no security or implementation hypothesis.
-/

set_option autoImplicit false
set_option exponentiation.threshold 512
open Polynomial

namespace QRCS.QMAC

/-- The registered result links little-endian bits, polynomial arithmetic,
word-level reduction and the quotient-field product for every pair of blocks. -/
theorem fieldModel :
    modulus = X^256 + X^10 + X^5 + X^2 + 1 ∧
    Irreducible modulus ∧
    IsField (AdjoinRoot modulus) ∧
    Nat.card (AdjoinRoot modulus) = 2^256 ∧
    Function.Bijective encode ∧
    (∀ m : Block, ∀ i j : ℕ, ∀ hi : i < 32, j < 8 →
      (bits (unpack m).val).coeff (8*i+j) =
        if (m.val[i]'(by rw [m.property]; exact hi)).val.testBit j then 1 else 0) ∧
    (∀ a b : Fin (2^256),
      bits (carryless 256 a.val b.val) = bits a.val * bits b.val) ∧
    (∀ n : ℕ, n < 2^512 →
      reduce n < 2^256 ∧ bits (reduce n) = bits n %ₘ modulus ∧
      ∀ i : ℕ, i < 4 → limb (reduce n) i = reducedWord n i) ∧
    (∀ a b : Block, encode (mulBlock a b) = encode a * encode b) := by
  refine ⟨modulus_eq, irreducible_modulus, AdjoinRoot.isField_iff_irreducible.mpr
    irreducible_modulus, order_field, block_bijection, ?_, ?_, ?_, mulBlock_correct⟩
  · intro m i j hi hj
    rw [coeff_bits, address m i j hi hj]
  · exact fun a b => bits_carryless _ a.val b.val b.isLt
  · exact fun n hn => ⟨reduce_lt n hn, remainder n hn, fun i hi => limb_reduction n i hn hi⟩

end QRCS.QMAC
