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
QMAC-05. Exchange a hidden coordinate with a fresh uniform choice while
preserving exactly the observations that define a branch of the experiment.
-/

set_option autoImplicit false
namespace QRCS.QMAC.Auth
noncomputable section

/-- Count a successful event inside a consistent branch. The exchange sends a
successful state and an arbitrary new coordinate to a consistent state and a
coordinate that restores success. This needs no positive-mass assumption. -/
theorem exchange_bound {A B : Type} [Finite A] [Finite B]
    (p win : A → Prop) (read : A → B) (put : A → B → A) (k : ℕ)
    (stable : ∀ a, p a → ∀ b, p (put a b))
    (getput : ∀ a b, read (put a b) = b)
    (undo : ∀ a, p a → ∀ b, put (put a b) (read a) = a)
    (bound : ∀ a, p a → count (fun b => win (put a b)) ≤ k) :
    count (fun a => p a ∧ win a) * Nat.card B ≤ count p * k := by
  let : Fintype {a : A // p a} := Fintype.ofFinite _
  let fiber (a : {a : A // p a}) := {b : B // win (put a.val b)}
  let exchange : {a : A // p a ∧ win a} × B → Sigma fiber :=
    fun u => ⟨⟨put u.1.val u.2, stable _ u.1.property.1 _⟩, read u.1.val, by
      change win (put (put u.1.val u.2) (read u.1.val))
      rw [undo _ u.1.property.1]
      exact u.1.property.2⟩
  have inj : Function.Injective exchange := by
    intro u v eq
    apply Prod.ext
    · apply Subtype.ext
      have h := congrArg (fun s : Sigma fiber => put s.1.val s.2.val) eq
      change put (put u.1.val u.2) (read u.1.val) = put (put v.1.val v.2) (read v.1.val) at h
      rwa [undo _ u.1.property.1, undo _ v.1.property.1] at h
    · have h := congrArg (fun s : Sigma fiber => read s.1.val) eq
      change read (put u.1.val u.2) = read (put v.1.val v.2) at h
      rwa [getput, getput] at h
  calc
    count (fun a => p a ∧ win a) * Nat.card B =
        Nat.card ({a : A // p a ∧ win a} × B) := (Nat.card_prod _ _).symm
    _ ≤ Nat.card (Sigma fiber) := Nat.card_le_card_of_injective exchange inj
    _ = ∑ a, Nat.card (fiber a) := Nat.card_sigma
    _ ≤ ∑ _a : {a : A // p a}, k := Finset.sum_le_sum fun a _ => bound _ a.property
    _ = count p * k := by
      rw [Finset.sum_const, Finset.card_univ, smul_eq_mul, count, Nat.card_eq_fintype_card]

end
end QRCS.QMAC.Auth
