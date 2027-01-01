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

import ScbLimits

/-! QSA-LEAN-07. Transfer the SCB-05 finite comparison to one fixed family.
Two separate comparison hypotheses are needed, one for each challenge source. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.SCB.Quant
open QRCS.SCB.Ideal
open QRCS.Quantitative (Environment Seed seedBytes Usage Budget Prices work Factor
  seedLoss total ceiling)
noncomputable section

structure Billing where
  prices : Prices
  steps : Bool → ℕ
  extraBytes : Bool → ℕ

def chargeFor (d : Config) (b : Billing) (g : Bool) :=
  work b.prices (budget d g (b.steps g) (b.extraBytes g))

def referenceProb (d : Config) (coins : List Strategy) (g : Bool) : ℚ :=
  if g then sampled d coins else independent d coins

/-- An open replacement estimate over every covered observer at this
budget. No comparison of the two fixed games occurs in this premise. -/
def Replacement (E : Environment) (d : Config) (b : Billing)
    (eligible : Bool → ℕ → List Strategy → Prop) (δ : Bool → ℚ) : Prop :=
  ∀ g, 0 ≤ δ g ∧ ∀ coins, 0 < coins.length → eligible g (chargeFor d b g) coins →
    |fixedProb E d coins g - referenceProb d coins g| ≤ δ g

def gaps (δ : Bool → ℚ) : Factor → ℚ
  | .seedGame _ g => δ g
  | _ => 0

def advantage (E : Environment) (d : Config) (coins : List Strategy) : ℚ :=
  |fixedProb E d coins true - fixedProb E d coins false|

private theorem total_eq (d : Config) (δ : Bool → ℚ) :
    total (usage d) (gaps δ) (.seedConcrete (profile d.p)) =
      δ true + δ false + (loss d : ℚ) / population d.p := by
  simp only [total, QRCS.Quantitative.factors, QRCS.Quantitative.charge,
    QRCS.Quantitative.remainder, gaps, add_zero, loss_eq]

theorem transfer :
    ∀ (E : Environment) (d : Config) (coins : List Strategy) (b : Billing)
      (eligible : Bool → ℕ → List Strategy → Prop) (δ : Bool → ℚ),
      Admitted d → 0 < coins.length →
      (∀ g, eligible g (chargeFor d b g) coins) →
      Replacement E d b eligible δ →
      advantage E d coins ≤ ceiling (usage d) (gaps δ) (.seedConcrete (profile d.p)) ∧
      advantage E d coins ≤ min 1 (δ true + δ false + (loss d : ℚ) / population d.p) ∧
      (∀ k : ℕ, (δ true + δ false + (loss d : ℚ) / population d.p) * 2 ^ k ≤ 1 →
        advantage E d coins ≤ 1 / 2 ^ k) ∧
      (∀ w k : ℕ, δ true + δ false ≤ (w : ℚ) / population d.p →
        fits d w k → d.q ≤ queryCap d w k → advantage E d coins ≤ 1 / 2 ^ k) := by
  intro E d coins b eligible δ hd hc member repl
  have h := (idealBound d coins hd hc).trans (min_le_right _ _)
  have unit : advantage E d coins ≤ 1 := by
    have a := (fixed_range E d coins true hc).2
    have c := (fixed_range E d coins false hc).2
    apply abs_le.mpr
    constructor <;> linarith [a.1, a.2, c.1, c.2]
  have shared : advantage E d coins ≤
      ceiling (usage d) (gaps δ) (.seedConcrete (profile d.p)) :=
    QRCS.Quantitative.quantitative.2.2.1 (usage d) (gaps δ) (profile d.p)
      (fixedProb E d coins true) (fixedProb E d coins false)
      (sampled d coins) (independent d coins)
      ((repl true).2 coins hc (member true)) ((repl false).2 coins hc (member false)) h unit
  have formula : advantage E d coins ≤ min 1
      (δ true + δ false + (loss d : ℚ) / population d.p) := by
    rw [ceiling, total_eq] at shared
    exact shared
  refine ⟨shared, formula, ?_, ?_⟩
  · intro k hk
    exact QRCS.Quantitative.quantitative.2.2.2.2.2.1 _ _ _ _ k shared
      (by rw [total_eq]; exact hk)
  · intro w k hw fit bound
    have scaled := (integerTest d w k).mpr ((limitTest d w k).mpr ⟨fit, bound⟩)
    rw [loss_eq] at scaled
    exact le_trans (le_trans formula (min_le_right _ _))
      (le_trans (add_le_add hw (le_refl _)) scaled)

end
end QRCS.SCB.Quant
