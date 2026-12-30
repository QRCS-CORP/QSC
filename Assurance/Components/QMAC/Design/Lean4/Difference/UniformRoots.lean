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

/-!
QMAC-04. Count distinct roots and evaluate exact uniform finite probabilities.
-/

set_option autoImplicit false
set_option exponentiation.threshold 512
open Polynomial
namespace QRCS.QMAC

/-- Uniform mass of an event on the QMAC field, as an exact rational number. -/
noncomputable def uniformProb (event : AdjoinRoot modulus → Prop) : ℚ :=
  (Nat.card {x : AdjoinRoot modulus // event x} : ℚ) / (Nat.card (AdjoinRoot modulus) : ℚ)

/-- Count each root only once, then normalize by the verified field order. -/
theorem uniform_roots (p : Polynomial (AdjoinRoot modulus)) (hp : p ≠ 0) (d : ℕ)
    (hd : p.natDegree ≤ d) :
    Nat.card {x : AdjoinRoot modulus // p.IsRoot x} ≤ min (2^256) d ∧
    uniformProb (fun x => p.IsRoot x) ≤ min 1 ((d : ℚ) / (2:ℚ)^256) := by
  classical
  let : Fact (Irreducible modulus) := ⟨irreducible_modulus⟩
  let : Finite (AdjoinRoot modulus) := Nat.finite_of_card_ne_zero (by rw [order_field]; decide)
  let s := {x : AdjoinRoot modulus | p.IsRoot x}
  have bound : s.ncard ≤ d := by
    calc
      s.ncard ≤ (p.roots.toFinset : Set (AdjoinRoot modulus)).ncard := by
        refine Set.ncard_le_ncard ?_
        intro x hx
        exact Multiset.mem_toFinset.mpr ((mem_roots hp).mpr hx)
      _ = p.roots.toFinset.card := Set.ncard_coe_finset _
      _ ≤ p.roots.card := Multiset.toFinset_card_le _
      _ ≤ p.natDegree := card_roots' p
      _ ≤ d := hd
  have size := s.ncard_le_card
  refine ⟨le_min (size.trans_eq order_field) bound, ?_⟩
  unfold uniformProb
  apply le_min
  · exact div_le_one_of_le₀ (Nat.cast_le.mpr size) (Nat.cast_nonneg _)
  · rw [order_field, Nat.cast_pow, Nat.cast_ofNat]
    exact div_le_div_of_nonneg_right (Nat.cast_le.mpr bound) (pow_nonneg (by decide) _)

end QRCS.QMAC
