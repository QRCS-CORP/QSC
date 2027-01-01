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

import QmacTransfer

/-!
QSA-LEAN-13. A distributional fact for a finite table. The master
selects an entire row before the interaction. Exchanging that row with
an independent table preserves the full experiment, including repetitions.
-/

set_option autoImplicit false
namespace QRCS.KeccakSecurity
open QRCS.QMAC.Auth QRCS.QMAC.Quant
noncomputable section

private theorem extra {A B : Type} [Finite B] [Nonempty B] (p : A → Prop) :
    prob (fun z : A × B => p z.1) = prob p := by
  let e : {z : A × B // p z.1} ≃ ({a : A // p a} × B) :=
    { toFun := fun z => (⟨z.val.1, z.property⟩, z.val.2)
      invFun := fun z => ⟨(z.1.val, z.2), z.1.property⟩
      left_inv := fun _ => rfl
      right_inv := fun _ => rfl }
  have h : count (fun z : A × B => p z.1) = count p * Nat.card B :=
    (Nat.card_congr e).trans (Nat.card_prod _ _)
  unfold prob
  rw [h, Nat.card_prod, Nat.cast_mul, Nat.cast_mul]
  exact mul_div_mul_right _ _ (ne_of_gt (Nat.cast_pos.mpr Nat.card_pos))

/-- F is the table over every master and public index. G is one spare row. -/
private def replaceRow {K I R : Type} (k : K) (F : K × I → R) (G : I → R) :
    K × I → R := by
  classical
  exact fun z => if z.1 = k then G z.2 else F z

private theorem atRow {K I R : Type} (k : K) (F : K × I → R) (G : I → R) :
    (fun i => replaceRow k F G (k, i)) = G := by
  classical
  funext i
  simp [replaceRow]

private theorem restore {K I R : Type} (k : K) (F : K × I → R) (G : I → R) :
    replaceRow k (replaceRow k F G) (fun i => F (k, i)) = F := by
  classical
  funext z
  rcases z with ⟨j, i⟩
  by_cases h : j = k
  · subst j
    simp [replaceRow]
  · simp only [replaceRow, ite_eq_right h]

/-- Keep exactly one common tape and one master across the complete table. -/
private def exchangeRows (C K I R : Type) :
    (((C × K) × (K × I → R)) × (I → R)) ≃
      ((C × (I → R)) × (K × (K × I → R))) where
  toFun z := ((z.1.1.1, fun i => z.1.2 (z.1.1.2, i)),
    (z.1.1.2, replaceRow z.1.1.2 z.1.2 z.2))
  invFun z := (((z.1.1, z.2.1), replaceRow z.2.1 z.2.2 z.1.2),
    fun i => z.2.2 (z.2.1, i))
  left_inv := by
    rintro ⟨⟨⟨c, k⟩, F⟩, G⟩
    change (((c, k), replaceRow k (replaceRow k F G) (fun i => F (k, i))),
      fun i => replaceRow k F G (k, i)) = _
    rw [restore, atRow]
  right_inv := by
    rintro ⟨⟨c, G⟩, k, F⟩
    change ((c, fun i => replaceRow k F G (k, i)),
      (k, replaceRow k (replaceRow k F G) (fun i => F (k, i)))) = _
    rw [restore, atRow]

/-- The two finite experiments have identical probability for every event
on the tape and the selected function, even if an index is read many times. -/
theorem sliceLaw :
    ∀ {C K I R : Type} [Finite C] [Finite K] [Nonempty K]
      [Finite I] [Finite R] [Nonempty R] (p : C → (I → R) → Prop),
      prob (fun z : (C × K) × (K × I → R) =>
        p z.1.1 (fun i => z.2 (z.1.2, i))) =
      prob (fun z : C × (I → R) => p z.1 z.2) := by
  intro C K I R _ _ _ _ _ _ p
  let a := fun z : (C × K) × (K × I → R) =>
    p z.1.1 (fun i => z.2 (z.1.2, i))
  let b := fun z : C × (I → R) => p z.1 z.2
  have h := transport (exchangeRows C K I R)
    (fun z : (C × (I → R)) × (K × (K × I → R)) => b z.1)
  exact (extra (B := I → R) a).symm.trans (h.trans (extra (B := K × (K × I → R)) b))

end
end QRCS.KeccakSecurity
