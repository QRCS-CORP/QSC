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

import OnlineExample
import OnlineBounds

/-! CSX-06. The two round profiles have independent sets of hypotheses. -/
set_option autoImplicit false
namespace QRCS.CSX.Online
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
noncomputable section

private theorem unit_gap {A B : Type} [Finite A] [Finite B] (x : A → Prop) (y : B → Prop) :
    |prob x - prob y| ≤ 1 := by
  have a := prob_range x
  have b := prob_range y
  apply abs_le.mpr
  constructor <;> linarith

def allTests (p : Profile) (w : Fuel) : Tests p w :=
  ⟨fun _ _ => True, fun _ _ _ => True, fun _ _ => True⟩

/-- Consistency witness for an admitted history with two checkpoints,
a fresh attempt and all primitive tests. Unit gaps are uninformative. -/
theorem consistent (p : Profile) (e : Family) (r : Price) (t : Tag p) :
    let c := allTests p sampleFuel
    Parameters p sampleRules sampleFuel ∧
    Admitted p sampleRules sampleFuel initial (twoCheckpoints p t) ∧
    Covers p e sampleFuel r c (twoCheckpoints p t) ∧
    Hypotheses p e sampleRules sampleFuel r c ⟨1,1,1⟩ := by
  have h := sample_safe p t
  refine ⟨h.1, h.2, ⟨fun _ => trivial, fun _ => trivial, fun _ _ => trivial,
    fun _ _ => trivial⟩, ?_⟩
  refine ⟨by norm_num, ?_, ?_, ?_⟩
  · intro test _
    unfold kdfGap
    exact unit_gap _ _
  · intro _ b a _ _
    unfold streamGap
    exact unit_gap _ _
  · intro a _ _
    unfold onlineGap
    exact unit_gap _ _

def ProfileResult (p : Profile) : Prop :=
  ∀ {C : Type} [Finite C] [Nonempty C] (e : Family) (d : Rules) (w : Fuel)
    (r : Price) (c : Tests p w) (g : Loss) (A : C → Tree p),
    Parameters p d w → (∀ x, Admitted p d w initial (A x)) →
    (∀ x, Covers p e w r c (A x)) → Hypotheses p e d w r c g →
    privacy p e d w A ≤ min (1/2) (g.derivation + g.stream) ∧
    (∀ b, forgery p e d w A b ≤ min 1 (g.derivation + g.online + (w.checks : ℚ) / 2^512))

private theorem specialize (p : Profile) : ProfileResult p := by
  intro C _ _ e d w r c g A domain safe cov hyp
  exact (online_bounds p e d w r c g A domain safe cov hyp).2

theorem profiles :
    Pinned.rounds .csx20 = 20 ∧ Pinned.rounds .csx40 = 40 ∧
    ProfileResult .csx20 ∧ ProfileResult .csx40 := by
  exact ⟨rfl,rfl,specialize _,specialize _⟩

end
end QRCS.CSX.Online
