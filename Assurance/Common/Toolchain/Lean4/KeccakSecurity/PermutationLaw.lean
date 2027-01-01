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

import SpongeCore
import QmacTransfer

/-!
QSA-LEAN-13. The ideal experiment chooses one uniform permutation for the
whole interaction. The first projection below accounts for one fixed image.
All later calls use the same permutation, including calls by the sponge.
-/

set_option autoImplicit false
namespace QRCS.KeccakSecurity
open QRCS.SCB
open QRCS.QMAC.Auth
noncomputable section

/-- A point in the uniform sample space acts on the full 200-byte state. -/
abbrev Ideal := Equiv.Perm Lanes

/-- The shared sponge calls the 24-round interface. A single draw supplies
every transition. The ideal model gives no semantics to reduced rounds. -/
def asOracle (π : Ideal) : QRCS.SCB.Keccak := fun _ => π

/-- Save the image of x and exchange it with y. The remaining permutation
maps x to y. Restoring the saved image recovers the original permutation. -/
private def separateImage {A : Type} (x y : A) :
    Equiv.Perm A ≃ A × {p : Equiv.Perm A // p x = y} := by
  classical
  let e : A → Equiv.Perm A := fun a => Equiv.swap a y
  have hit (a : A) : e a a = y := Equiv.swap_apply_left a y
  refine
    { toFun := fun p => (p x, ⟨p.trans (e (p x)), hit (p x)⟩)
      invFun := fun z => z.2.val.trans (e z.1).symm
      left_inv := ?_
      right_inv := ?_ }
  · intro p
    apply Equiv.ext
    intro a
    exact (e (p x)).symm_apply_apply (p a)
  · rintro ⟨a, p, hp⟩
    have ha : (p.trans (e a).symm) x = a := by
      change (e a).symm (p x) = a
      rw [hp, ← hit a]
      exact (e a).symm_apply_apply a
    apply Prod.ext
    · exact ha
    · apply Subtype.ext
      change (p.trans (e a).symm).trans (e ((p.trans (e a).symm) x)) = p
      rw [ha]
      apply Equiv.ext
      intro b
      exact (e a).apply_symm_apply (p b)

/-- Every prescribed output has exactly the reciprocal state-space mass. -/
private theorem uniformImage {A : Type} [Finite A] (x y : A) :
    prob (fun p : Equiv.Perm A => p x = y) = 1 / (Nat.card A : ℚ) := by
  letI : Nonempty A := ⟨x⟩
  letI : Nonempty (Equiv.Perm A) := ⟨Equiv.refl A⟩
  letI : Finite (Equiv.Perm A) :=
    Finite.of_injective (fun p : Equiv.Perm A => fun a => p a) (by
      intro p q h
      exact Equiv.ext (fun a => congrFun h a))
  have split : Nat.card (Equiv.Perm A) =
      Nat.card A * count (fun p : Equiv.Perm A => p x = y) :=
    (Nat.card_congr (separateImage x y)).trans (Nat.card_prod _ _)
  unfold prob
  apply (div_eq_div_iff (Nat.cast_pos.mpr Nat.card_pos).ne'
    (Nat.cast_pos.mpr Nat.card_pos).ne').mpr
  rw [one_mul, split, Nat.cast_mul, mul_comm]

theorem permutationLaw :
    (∀ (π : Ideal) (x : Lanes),
      π.symm (asOracle π 24 x) = x ∧ asOracle π 24 (π.symm x) = x) ∧
    (∀ (π : Ideal) (x y : Lanes), asOracle π 24 x = asOracle π 24 y ↔ x = y) ∧
    (∀ x y : Lanes,
      prob (fun π : Ideal => asOracle π 24 x = y) = 1 / (Nat.card Lanes : ℚ)) := by
  refine ⟨fun π x => ⟨π.symm_apply_apply x, π.apply_symm_apply x⟩, ?_, ?_⟩
  · intro π x y
    exact ⟨fun h => π.injective h, fun h => congrArg (asOracle π 24) h⟩
  · intro x y
    exact uniformImage x y

end
end QRCS.KeccakSecurity
