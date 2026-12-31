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
QMAC-05. Count events and partition a finite sample by an observable
response. The partition includes every response, even those of mass zero.
-/

set_option autoImplicit false
namespace QRCS.QMAC.Auth
noncomputable section

/-- Number of outcomes satisfying the event in the finite experiment. -/
def count {A : Type} (p : A → Prop) : ℕ := Nat.card {a : A // p a}

/-- Event inclusion preserves the order of counts. -/
theorem count_mono {A : Type} [Finite A] {p q : A → Prop} (h : ∀ a, p a → q a) :
    count p ≤ count q :=
  Set.ncard_le_ncard (s := {a | p a}) (t := {a | q a}) (fun {a} ha => h a ha)

/-- The union bound needs no independence between events. -/
theorem count_union {A : Type} [Finite A] (p q : A → Prop) :
    count (fun a => p a ∨ q a) ≤ count p + count q := by
  have h := Set.ncard_union_add_ncard_inter {a | p a} {a | q a}
  exact (Nat.le_add_right _ _).trans_eq h

/-- The full event comprises the entire sample space. -/
theorem count_true (A : Type) : count (fun _ : A => True) = Nat.card A :=
  Set.ncard_univ A

/-- The impossible event has zero outcomes. -/
theorem count_false (A : Type) : count (fun _ : A => False) = 0 :=
  Set.ncard_empty A

/-- Each outcome belongs to the unique branch selected by its response. -/
theorem count_split {A B : Type} [Finite A] [Fintype B] (p : A → Prop) (f : A → B) :
    count p = ∑ b : B, count (fun a => p a ∧ f a = b) := by
  let e : {a : A // p a} ≃ (Σ b : B, {a : A // p a ∧ f a = b}) :=
    { toFun := fun a => ⟨f a.val, a.val, a.property, rfl⟩
      invFun := fun s => ⟨s.2.val, s.2.property.1⟩
      left_inv := fun _ => rfl
      right_inv := by
        rintro ⟨b, a, ha, rfl⟩
        rfl }
  exact (Nat.card_congr e).trans Nat.card_sigma

end
end QRCS.QMAC.Auth
