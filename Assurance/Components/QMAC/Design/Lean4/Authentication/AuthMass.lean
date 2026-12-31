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

import AuthCount

/-!
QMAC-05. Normalize finite counts and average a bound over an independent
choice of random tape. The same tape is used throughout an interaction.
-/

set_option autoImplicit false
namespace QRCS.QMAC.Auth
noncomputable section

/-- Exact uniform probability on the given finite sample space. -/
def prob {A : Type} (p : A → Prop) : ℚ :=
  (count p : ℚ) / (Nat.card A : ℚ)

/-- Every event has probability at most one. -/
theorem prob_one {A : Type} [Finite A] (p : A → Prop) : prob p ≤ 1 := by
  have h : count p ≤ Nat.card A := Set.ncard_le_card {a | p a}
  exact div_le_one_of_le₀ (Nat.cast_le.mpr h) (Nat.cast_nonneg _)

/-- Split the joint sample by its first coordinate. Each fiber uses the same
upper bound, so the exact rational bound also holds for the joint experiment. -/
theorem mixed_bound {C A : Type} [Finite C] [Finite A] [Nonempty C] [Nonempty A]
    (p : C → A → Prop) (k n : ℕ) (hn : 0 < n)
    (h : ∀ c, count (p c) * n ≤ Nat.card A * k) :
    prob (fun z : C × A => p z.1 z.2) ≤ (k : ℚ) / (n : ℚ) := by
  let : Fintype C := Fintype.ofFinite C
  let e : {z : C × A // p z.1 z.2} ≃ (Σ c : C, {a : A // p c a}) :=
    { toFun := fun z => ⟨z.val.1, z.val.2, z.property⟩
      invFun := fun s => ⟨(s.1, s.2.val), s.2.property⟩
      left_inv := fun _ => rfl
      right_inv := fun _ => rfl }
  have split : count (fun z : C × A => p z.1 z.2) = ∑ c : C, count (p c) :=
    (Nat.card_congr e).trans Nat.card_sigma
  unfold prob
  apply (div_le_div_iff₀ (Nat.cast_pos.mpr Nat.card_pos) (Nat.cast_pos.mpr hn)).mpr
  rw [mul_comm (k : ℚ), ← Nat.cast_mul, ← Nat.cast_mul, Nat.cast_le, split,
    Finset.sum_mul, Nat.card_prod]
  calc
    _ ≤ ∑ _c : C, Nat.card A * k := Finset.sum_le_sum fun c _ => h c
    _ = Nat.card C * Nat.card A * k := by
      rw [Finset.sum_const, Finset.card_univ, smul_eq_mul, ← Nat.card_eq_fintype_card, mul_assoc]

end
end QRCS.QMAC.Auth
