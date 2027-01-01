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

import ScbTransfer

/-! QSA-LEAN-07. Profile ceilings and hypothetical probability targets.
These allowances are conditions of the example, never estimates of Keccak. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.SCB.Quant
open QRCS.SCB.Ideal
open QRCS.Quantitative (Environment Seed seedBytes Usage Budget Prices work Factor
  seedLoss total ceiling)
noncomputable section

def idealExponent : Profile → ℕ
  | .p256 => 214
  | .p512 => 470

def target : Profile → ℕ
  | .p256 => 128
  | .p512 => 256

private theorem sample_loss (p : Profile) : loss (exampleConfig p) = 4303557732093 := by
  have h := pairs_twice 1002
  change 1002 * 2 ^ 32 + pairs 1002 = 4303557732093
  omega

private theorem small (d : Config) (hd : Admitted d) (hq : d.q ≤ 2 ^ 32) :
    (loss d : ℚ) / population d.p < 1 / 2 ^ idealExponent d.p := by
  have hm : (loss d : ℚ) < (((2 ^ 42 : ℕ)) : ℚ) :=
    Nat.cast_lt.mpr (small_loss d hd hq).1
  have hp : 0 < population d.p := by rw [population_bits]; exact Nat.two_pow_pos _
  have eq : (((2 ^ 42 : ℕ) : ℚ) / population d.p) = 1 / 2 ^ idealExponent d.p := by
    cases d.p <;> norm_num [population, width, idealExponent]
  exact lt_of_lt_of_eq (div_lt_div_of_pos_right hm (Nat.cast_pos.mpr hp)) eq

private theorem arithmetic (p : Profile) :
    (1 : ℚ) / 2 ^ (target p + 2) + 1 / 2 ^ (target p + 2) +
      1 / 2 ^ idealExponent p ≤ 1 / 2 ^ target p := by
  cases p <;> norm_num [target, idealExponent]

theorem examples :
    (∀ p : Profile,
      Admitted (exampleConfig p) ∧ loss (exampleConfig p) = 4303557732093 ∧
      privateCalls (exampleConfig p) true = 2002 ∧
      legal (exampleConfig p) (2 ^ 48) ⟨⟨.digest, []⟩, width p + 1⟩ = false) ∧
    (∀ d : Config, d.q = 0 → loss d = pairs (d.cpu + 2)) ∧
    (∀ (d : Config) (coins : List Strategy),
      Admitted d → 0 < coins.length → d.q ≤ 2 ^ 32 →
      |sampled d coins - independent d coins| < 1 / 2 ^ idealExponent d.p) ∧
    (∀ (E : Environment) (d : Config) (coins : List Strategy) (b : Billing)
      (eligible : Bool → ℕ → List Strategy → Prop) (δ : Bool → ℚ),
      Admitted d → 0 < coins.length → d.q ≤ 2 ^ 32 →
      (∀ g, eligible g (chargeFor d b g) coins) →
      Replacement E d b eligible δ →
      (∀ g, δ g ≤ 1 / 2 ^ (target d.p + 2)) →
      advantage E d coins ≤ 1 / 2 ^ target d.p) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro p
    refine ⟨example_admitted p, sample_loss p, rfl, ?_⟩
    cases p <;> decide
  · intro d h
    simp [loss, h]
  · intro d coins hd hc hq
    have h := (idealBound d coins hd hc).trans (min_le_right _ _)
    rw [loss_eq] at h
    exact lt_of_le_of_lt h (small d hd hq)
  · intro E d coins b eligible δ hd hc hq member repl hg
    have h := (transfer E d coins b eligible δ hd hc member repl).2.1
    exact le_trans (le_trans h (min_le_right _ _))
      (le_trans (add_le_add (add_le_add (hg true) (hg false)) (small d hd hq).le)
        (arithmetic d.p))

end
end QRCS.SCB.Quant
