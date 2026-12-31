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

import FreshMass

/-! CSX-05. Finite uniform products and the independent challenge bit. -/
set_option autoImplicit false
namespace QRCS.CSX.Fresh
noncomputable section

/-- Partition the successful pairs by their first coordinate. -/
theorem product_left {A B : Type} [Finite A] [Finite B] (p : A × B → Prop) :
    prob p = avg (fun a : A => prob (fun b : B => p (a, b))) := by
  let : Fintype A := Fintype.ofFinite _
  let e : {x : A × B // p x} ≃ (Σ a : A, {b : B // p (a, b)}) :=
    { toFun := fun x => ⟨x.val.1, x.val.2, x.property⟩
      invFun := fun x => ⟨(x.1, x.2.val), x.2.property⟩
      left_inv := fun _ => rfl
      right_inv := fun _ => rfl }
  have h : count p = ∑ a : A, count (fun b : B => p (a, b)) :=
    (Nat.card_congr e).trans Nat.card_sigma
  change (count p : ℚ) / Nat.card (A × B) =
    (∑ a : A, (count (fun b : B => p (a, b)) : ℚ) / Nat.card B) / Nat.card A
  rw [h, Nat.card_prod, Nat.cast_mul, Nat.cast_sum]
  simp only [div_eq_mul_inv, ← Finset.sum_mul, mul_inv_rev, mul_assoc]

/-- Swapping the independent tapes preserves probability. -/
theorem product_right {A B : Type} [Finite A] [Finite B] (p : A × B → Prop) :
    prob p = avg (fun b : B => prob (fun a : A => p (a, b))) := by
  let q : B × A → Prop := fun x => p (x.2, x.1)
  let e : {x : A × B // p x} ≃ {x : B × A // q x} :=
    { toFun := fun x => ⟨(x.val.2, x.val.1), x.property⟩
      invFun := fun x => ⟨(x.val.2, x.val.1), x.property⟩
      left_inv := fun _ => rfl
      right_inv := fun _ => rfl }
  have h : count p = count q := Nat.card_congr e
  have eq : prob p = prob q := by
    rw [prob, prob, h, Nat.card_prod, Nat.card_prod, mul_comm (Nat.card A)]
  exact eq.trans (product_left q)

/-- Both challenge-bit choices have weight one half. -/
theorem fair_mean (f : Bool → ℚ) : avg f = (f true + f false) / 2 := by
  unfold avg
  rw [Subsingleton.elim (Fintype.ofFinite Bool) (inferInstance : Fintype Bool)]
  rw [Fintype.sum_bool, Nat.card_eq_fintype_card, Fintype.card_bool]
  norm_num

end
end QRCS.CSX.Fresh
