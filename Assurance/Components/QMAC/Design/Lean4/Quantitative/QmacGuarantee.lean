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

import QmacLimits

/-! QSA-LEAN-06. Apply the retained adaptive game to the shared quantitative
framework. The byte test includes the full random tape, with one allowance
for the entire derivation service. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.QMAC.Quant
open QRCS.QMAC.Auth
open QRCS.Quantitative
noncomputable section

/-- The member premise accounts for all work of the compiled test at the
declared prices. The joint row premise remains external. -/
theorem authentication :
    ∀ {I C : Type} [Finite I] [Finite C] [Nonempty C] {d q v : ℕ}
      (E : Environment) (u : Inputs I) (a : C → Plan I d)
      (r : Prices) (t b : ℕ) (allow : ℕ → (C → Reader I) → Prop) (ε : ℚ),
      (∀ c, Auth.Budget q v (a c)) →
      allow (work r (usage q v d t b).limit) (liftTest (reduction u a)) →
      RowPRF E u (allow (work r (usage q v d t b).limit)) (q + v) ((q + v) * d) ε →
      (∀ c, Charged (q + v) ((q + v) * d) (liftTest (reduction u a) c)) ∧
      rowGap E u (liftTest (reduction u a)) = |real (derivePair E) u a - ideal u a| ∧
      ideal u a ≤ min 1 ((v : ℚ) * d / 2 ^ 256) ∧
      real (derivePair E) u a ≤ ceiling (usage q v d t b) (losses ε) .forgery ∧
      real (derivePair E) u a ≤ min 1 (ε + (v : ℚ) * d / 2 ^ 256) ∧
      (∀ k : ℕ, (ε + (v : ℚ) * d / 2 ^ 256) * 2 ^ k ≤ 1 →
        real (derivePair E) u a ≤ 1 / 2 ^ k) ∧
      (∀ w k : ℕ, ε ≤ (w : ℚ) / 2 ^ 256 → 0 < d → w * 2 ^ k ≤ 2 ^ 256 →
        v ≤ checkCap d w k → real (derivePair E) u a ≤ 1 / 2 ^ k) := by
  intro I C _ _ _ d q v E u a r t b allow ε h member prf
  let ok := allow (work r (usage q v d t b).limit)
  have prior := QRCS.QMAC.forgeryBound.2.2.2.1 (derivePair E) u a h
  have bound := prior.2.2.2 (fun s => ok (liftTest s)) ε member
    (toJoint E u ok _ _ ε prf)
  have formula : total (usage q v d t b) (losses ε) .forgery =
      ε + (v : ℚ) * d / 2 ^ 256 :=
    QRCS.Quantitative.quantitative.2.2.2.2.2.2.1 _ _
  have shared : real (derivePair E) u a ≤ ceiling (usage q v d t b) (losses ε) .forgery := by
    rw [ceiling, formula]
    exact bound
  refine ⟨fun c => same_cost _ (prior.1 c), (same_gap E u _).trans prior.2.1,
    prior.2.2.1, shared, bound, ?_, ?_⟩
  · intro k hk
    exact QRCS.Quantitative.quantitative.2.2.2.2.2.1 _ _ _ _ k shared
      (by rw [formula]; exact hk)
  · intro w k he hd hw hv
    have num := (cap_iff v d w k hd hw).mpr hv
    have scaled := (integer_test v d w k).mpr num
    exact le_trans (le_trans bound (min_le_right _ _))
      (le_trans (add_le_add he (le_refl _)) scaled)

end
end QRCS.QMAC.Quant
