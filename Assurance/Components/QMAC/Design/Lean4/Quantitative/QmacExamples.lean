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

import QmacGuarantee

/-! QSA-LEAN-06. An admitted adaptive transcript and a worked conditional
probability target. No numerical estimate for cSHAKE256 is made here. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.QMAC.Quant
open QRCS.QMAC.Auth
open QRCS.Quantitative
noncomputable section

def exampleInputs : Inputs Unit :=
  ⟨fun _ => (zeroBlock, []), fun _ _ _ => Subsingleton.elim _ _⟩

/-- Obtain one tag, replay it, then try the disclosed tag on a different
message only after the successful replay response. -/
def examplePlan : Plan Unit 2 :=
  .issue () [] (by unfold valid; decide) (fun t =>
    .check () [] t (by unfold valid; decide) (fun b =>
      if b then .check () [0] t (by unfold valid; decide) (fun _ => .stop) else .stop))

private theorem example_cost : Auth.Budget 1 2 examplePlan := by
  apply Auth.Budget.issue
  intro t
  apply Auth.Budget.check
  intro b
  cases b
  · exact .stop
  · exact .check (fun _ => .stop)

private theorem replay_step (R : Table Unit) :
    wins exampleInputs R (fun _ => none) examplePlan ↔ tag (R ()) [0] = tag (R ()) [] := by
  have first : unused exampleInputs (fun _ => none) () := fun _ _ => rfl
  simp [examplePlan, wins, first, record]

/-- The byte limit is inclusive and the check budget is an upper bound.
The second conjunct of the application requires the hypothetical row bound. -/
theorem examples :
    degree 0 = 2 ∧ degree 31 = 2 ∧ degree 32 = 3 ∧
    degree (2 ^ 20) = 32770 ∧ degree (2 ^ 64 - 1) = 2 ^ 59 + 1 ∧
    Auth.Budget 1 2 examplePlan ∧
    (∀ R : Table Unit, wins exampleInputs R (fun _ => none) examplePlan ↔
      tag (R ()) [0] = tag (R ()) []) ∧
    (∀ {I C : Type} [Finite I] [Finite C] [Nonempty C] {q : ℕ}
      (E : Environment) (u : Inputs I) (a : C → Plan I (degree (2 ^ 20)))
      (r : Prices) (t b : ℕ) (allow : ℕ → (C → Reader I) → Prop),
      (∀ c, Auth.Budget q (2 ^ 32) (a c)) →
      ideal u a < 1 / 2 ^ 208 ∧
      (allow (work r (usage q (2 ^ 32) (degree (2 ^ 20)) t b).limit)
        (liftTest (reduction u a)) →
      RowPRF E u (allow (work r (usage q (2 ^ 32) (degree (2 ^ 20)) t b).limit))
        (q + 2 ^ 32) ((q + 2 ^ 32) * degree (2 ^ 20)) (1 / 2 ^ 129) →
      real (derivePair E) u a ≤ 1 / 2 ^ 128)) := by
  refine ⟨by decide, by decide, by decide, by decide, by decide,
    example_cost, replay_step, ?_⟩
  intro I C _ _ _ q E u a r t b allow h
  constructor
  · have hi := (ideal_bound u a h).trans (min_le_right _ _)
    exact lt_of_le_of_lt hi (by norm_num [degree])
  · intro member prf
    have result := authentication E u a r t b allow (1 / 2 ^ 129) h member prf
    exact result.2.2.2.2.2.1 128 (by norm_num [degree])

end
end QRCS.QMAC.Quant
