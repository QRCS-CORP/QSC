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

import Mathlib.FieldTheory.Finite.Extension

set_option autoImplicit false

namespace QRCS.QMAC

open Polynomial

/-- Rabin's irreducibility criterion over GF(2) at degree 256.
The only prime divisor of 256 is 2, so the sole coprimality check is at 128. -/
theorem criterion (p : Polynomial (ZMod 2)) (hd : p.natDegree = 256)
    (hfull : p ∣ X ^ (2 ^ 256 : ℕ) - X)
    (hhalf : IsCoprime p (X ^ (2 ^ 128 : ℕ) - X)) : Irreducible p := by
  rw [irreducible_iff_dvd_X_pow_card_pow_sub_X_and_isCoprime', hd, Nat.card_zmod]
  refine ⟨by decide, hfull, ?_⟩
  intro q hq hdiv
  have htwo : q = 2 := Nat.prime_eq_prime_of_dvd_pow (m := 8) hq Nat.prime_two hdiv
  subst q
  exact hhalf

/-- Lift a quotient inverse to a Bézout identity, without assuming that the
quotient is a field. -/
private theorem coprime_of_inverse (p f : Polynomial (ZMod 2))
    (h : ∃ t : AdjoinRoot p, AdjoinRoot.mk p f * t = 1) : IsCoprime p f := by
  obtain ⟨t, ht⟩ := h
  obtain ⟨b, rfl⟩ := AdjoinRoot.mk_surjective t
  have hdiv : p ∣ 1 - b * f := by
    rw [← AdjoinRoot.mk_eq_mk, map_one, map_mul, mul_comm, ht]
  obtain ⟨a, ha⟩ := hdiv
  refine ⟨a, b, ?_⟩
  rw [mul_comm a p, ← ha, sub_add_cancel]

/-- Check the two Rabin witnesses directly in the quotient ring. The second
witness is an explicit inverse, so no field instance is needed beforehand. -/
theorem certified (p : Polynomial (ZMod 2)) (hd : p.natDegree = 256)
    (hfull : (AdjoinRoot.mk p X) ^ (2 ^ 256 : ℕ) = AdjoinRoot.mk p X)
    (hhalf : ∃ t : AdjoinRoot p,
      ((AdjoinRoot.mk p X) ^ (2 ^ 128 : ℕ) + AdjoinRoot.mk p X) * t = 1) :
    Irreducible p := by
  apply criterion p hd
  · rw [← AdjoinRoot.mk_eq_mk, map_pow]
    exact hfull
  · apply coprime_of_inverse
    rw [CharTwo.sub_eq_add, map_add, map_pow]
    exact hhalf

end QRCS.QMAC
