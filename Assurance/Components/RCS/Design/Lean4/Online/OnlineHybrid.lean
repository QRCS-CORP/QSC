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

import OnlinePremises

/-! RCS-06. Reduction losses at a fixed challenge bit and adversary tape. -/
set_option autoImplicit false
namespace QRCS.RCS.Online
open QRCS.RCS.Fresh
open QRCS.RCS.Model QRCS.RCS.Derivation
noncomputable section

def referenceRate (p : Profile) (e : Family) (w : Fuel) (a : Tree p) : ℚ :=
  avg (fun key : MacKey p => randomAnswer w (permTest p e w a key) false)

/-- The joint derivation test gets one pair. After replacement we can
condition on the independent MAC key. The ideal pad probability is the
same for either challenge bit, even with adaptive exposure of genuine tags. -/
theorem privacy_step (p : Profile) (e : Family) (d : Rules) (w : Fuel) (r : Price)
    (c : Tests p w) (g : Loss) (a : Tree p) (b : Bool)
    (domain : Parameters p d w) (safe : Admitted p d w initial a)
    (cov : Covers p e w r c a) (hyp : Hypotheses p e d w r c g) :
    |guessRate p e d w a b - referenceRate p e w a| ≤ privacyLoss w g := by
  let test := privacyTest p e w a b
  have dk : |guessRate p e d w a b - prob test| ≤ g.derivation :=
    hyp.jointBound test (cov.hide b)
  have rest : |prob test - referenceRate p e w a| ≤ g.permutation + switchCost w.blocks := by
    rw [product_right]
    apply avg_gap
    intro key
    let A := permTest p e w a key
    have distinct : Distinct w.blocks [] A := script_distinct _ d w initial a safe
    have real : (fun ks : RoundKeys p => test (ks, key)) =
        (fun ks => runScript (blockOracle p ks) b A = true) := by
      funext ks
      exact congrArg (· = true) (script_same _ _ d w initial a b safe)
    have same : randomAnswer w A b = randomAnswer w A false := by
      cases b with
      | false => rfl
      | true => exact blind w.blocks (erase A) (fits_script _ _ _ distinct)
    rw [real, ← show randomAnswer w (permTest p e w a key) b = _ from same]
    exact (switched p w.blocks b A domain.2.1).trans
      (add_le_add (hyp.blockBound b A (cov.perm b key) distinct) le_rfl)
  unfold privacyLoss
  rw [add_assoc]
  exact (abs_sub_le _ (prob test) _).trans (add_le_add dk rest)

/-- Condition on the independent round keys. Guessing is against a single
consistent table. A fresh input hit is the first admissible acceptance. -/
theorem accept_step (p : Profile) (e : Family) (d : Rules) (w : Fuel) (r : Price)
    (c : Tests p w) (g : Loss) (a : Tree p) (b : Bool)
    (safe : Admitted p d w initial a) (cov : Covers p e w r c a) (hyp : Hypotheses p e d w r c g) :
    acceptRate p e d w a b ≤ authLoss p w g := by
  let test := firstTest p e w a b
  have dk : |acceptRate p e d w a b - prob test| ≤ g.derivation :=
    hyp.jointBound test (cov.check b)
  have rest : prob test ≤ g.online + guessCost p w.checks := by
    rw [product_left]
    apply avg_bound
    intro ks
    let A := historyTest p w a b ks
    have cap : Budget (p := p) d w.issues w.checks w.bytes [] A :=
      online_budget _ _ _ d w initial a _ le_rfl le_rfl safe
    have real : (fun key : MacKey p => test (ks, key)) =
        (fun key => hit (chainTag p e key) [] A) := by
      funext key
      exact propext (online_same _ _ _ _ _)
    rw [real]
    have mac := hyp.onlineBound A (cov.tag b ks) cap
    unfold onlineGap at mac
    have gap := (abs_le.mp mac).2
    exact (sub_le_iff_le_add.mp gap).trans (add_le_add le_rfl (online_ideal (p := p) _ _ _ _ A cap))
  rw [authLoss, add_assoc]
  exact (sub_le_iff_le_add.mp (abs_le.mp dk).2).trans (add_le_add le_rfl rest)

end
end QRCS.RCS.Online
