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

import ScbGames

/-!
QSA-LEAN-14. Separate the two comparisons in each seeded-output game.
Resource eligibility and canonical framing apply to the same observer
on both sides of each comparison. All four estimates remain explicit.
-/

set_option autoImplicit false
set_option exponentiation.threshold 1024
set_option maxHeartbeats 1200000
namespace QRCS.ScbSecurity
open QRCS.SCB QRCS.SCB.Ideal QRCS.SCB.Model
open QRCS.Quantitative (Environment)
noncomputable section

abbrev Classifier := Bool → Nat → List Strategy → Prop

/-- Require canonical inputs along all possible branches, including
the ones selected after the observer learns the output. -/
def Covered (d : Config) (eligible : Classifier) (g : Bool) (w : Nat)
    (coins : List Strategy) : Prop :=
  eligible g w coins ∧ ∀ a ∈ coins, ∀ y : Bytes, Clean d.p (a y)

/-- Quantify over the same public and private environment. This includes
the fixed implementation model and each possible permutation draw. -/
theorem coveredTrace :
    ∀ (d : Config) (eligible : Classifier) (g : Bool) (w : Nat) (coins : List Strategy),
      Covered d eligible g w coins → ∀ (a : Strategy), a ∈ coins →
      ∀ (K : QRCS.SCB.Keccak) (y : Bytes),
        (Quant.observe (world K) d a y).trace.length ≤ d.q ∧
        ((Quant.observe (world K) d a y).trace.map cost).sum ≤ d.budget ∧
        ((Quant.observe (world K) d a y).trace.map (blockCharge d.p)).sum * rate d.p
          ≤ d.budget ∧
        (∀ q ∈ (Quant.observe (world K) d a y).trace, Canonical d.p q.addr ∧
          (∀ u : Address, Canonical d.p u → q.addr.input = u.input → q.addr = u)) := by
  intro d eligible g w coins ok a ha K y
  have limits := Quant.interfaces.2.2.2.2.2.2 (world K) d a y
  have path := traceLaw d (Quant.fixed (world K) d) d.budget (List.replicate d.q [])
    (a y) (ok.2 a ha y)
  exact ⟨limits.1, limits.2, path.2, path.1⟩

/-- Open computational comparison for the complete fixed and permuted
experiments under the stated classification and work charges. -/
def FixedEstimate (d : Config) (b : Quant.Billing) (eligible : Classifier)
    (η : Bool → ℚ) : Prop :=
  ∀ g, 0 ≤ η g ∧ ∀ coins, 0 < coins.length →
    Covered d eligible g (Quant.chargeFor d b g) coins →
    |Quant.fixedProb (world QRCS.Keccak.fixed) d coins g - permProb d coins g| ≤ η g

/-- Open ideal-model estimate. Supply both marginals and a bound on
mismatching the byte transcript, with no condition on the decision bit. -/
def PairEstimate (d : Config) (b : Quant.Billing) (eligible : Classifier)
    (δ : Bool → ℚ) : Prop :=
  ∀ g, 0 ≤ δ g ∧ ∀ coins, 0 < coins.length →
    Covered d eligible g (Quant.chargeFor d b g) coins →
    ∃ w : Pairing d coins g, missed w ≤ δ g

/-- Discharge the exact interface used by QSA-LEAN-07 for both games. -/
theorem replacementLaw :
    ∀ (d : Config) (b : Quant.Billing) (eligible : Classifier) (η δ : Bool → ℚ),
      FixedEstimate d b eligible η → PairEstimate d b eligible δ →
      Quant.Replacement (world QRCS.Keccak.fixed) d b (Covered d eligible)
        (fun g => η g + δ g) := by
  intro d b eligible η δ he hp g
  refine ⟨add_nonneg (he g).1 (hp g).1, ?_⟩
  intro coins hc ok
  obtain ⟨w, hw⟩ := (hp g).2 coins hc ok
  have h := abs_le.mp ((he g).2 coins hc ok)
  have j := abs_le.mp ((couplingLaw d coins g w).trans hw)
  apply abs_le.mpr
  constructor <;> linarith [h.1, h.2, j.1, j.2]

/-- Add the ideal SCB loss once. The final threshold is an implication
with an explicit rational premise for any requested exponent. -/
theorem seededBound :
    ∀ (d : Config) (coins : List Strategy) (b : Quant.Billing)
      (eligible : Classifier) (η δ : Bool → ℚ),
      Admitted d → 0 < coins.length →
      (∀ g, Covered d eligible g (Quant.chargeFor d b g) coins) →
      FixedEstimate d b eligible η → PairEstimate d b eligible δ →
      Quant.advantage (QRCS.Integration.Scb.environment (fun _ _ => 0)) d coins ≤
        min 1 ((η true + δ true) + (η false + δ false) + (loss d : ℚ) / population d.p) ∧
      (∀ k : Nat, ((η true + δ true) + (η false + δ false) +
        (loss d : ℚ) / population d.p) * 2 ^ k ≤ 1 →
        Quant.advantage (QRCS.Integration.Scb.environment (fun _ _ => 0)) d coins ≤
          1 / 2 ^ k) := by
  intro d coins b eligible η δ hd hc ok he hp
  have repl := replacementLaw d b eligible η δ he hp
  have h := Quant.transfer (world QRCS.Keccak.fixed) d coins b (Covered d eligible)
    (fun g => η g + δ g) hd hc ok repl
  rw [← (sharedRelease d []).1]
  exact ⟨h.2.1, h.2.2.1⟩

end
end QRCS.ScbSecurity
