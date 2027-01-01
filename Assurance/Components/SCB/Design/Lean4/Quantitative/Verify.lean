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

import ScbExamples

/-! QSA-LEAN-07. Independent full-type and logical dependency checks. -/
set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.SCB.Quant
open QRCS.SCB.Ideal
open QRCS.Quantitative (Environment Seed seedBytes Usage Budget Prices work Factor
  seedLoss total ceiling)
noncomputable section

example : (∀ p : Profile, seedBytes (profile p) = width p ∧
      QRCS.Quantitative.rate (profile p) = rate p ∧ Function.Injective (address p)) ∧
    (∀ (d : Config) (k : Bytes), address d.p (streamAddr d k) =
      .shake (profile d.p) ((finish (rate d.p) 0x1f k).map UInt8.ofFin)) ∧
    (∀ (E : Environment) (d : Config) (a : Ideal.Address) (x : Bytes),
      install (fixed E d) a x = fixed E d ∧ answer (fixed E d) a x = row E d a) ∧
    (∀ (E : Environment) (d : Config) (x : Query) (b : ℕ),
      b ≤ d.budget → legal d b x = true →
      ((row E d x.addr).take x.want).length = x.want) ∧
    (∀ (E : Environment) (d : Config) (a : Ideal.Address) (m n : ℕ), m ≤ n →
      ((row E d a).take n).take m = (row E d a).take m) ∧
    (∀ (E : Environment) (d : Config) (s : Bytes),
      (release E d s).table = fixed E d ∧ (release E d s).output.length = d.n) ∧
    (∀ (E : Environment) (d : Config) (a : Strategy) (y : Bytes),
      (observe E d a y).trace.length ≤ d.q ∧
      ((observe E d a y).trace.map cost).sum ≤ d.budget) := QRCS.SCB.Quant.interfaces

#print axioms QRCS.SCB.Quant.interfaces

example : (∀ (d : Config) (coins : List Strategy), 0 < coins.length →
      0 < mass d coins ∧
      |sampled d coins - independent d coins| =
        (gap (tapes d coins) (hidden d) (real d) (ideal d) : ℚ) / mass d coins ∧
      independent d coins =
        (((tapes d coins).filter (ideal d)).length : ℚ) / (tapes d coins).length) ∧
    (∀ (E : Environment) (d : Config) (coins : List Strategy) (g : Bool),
      0 < coins.length →
      0 < coins.length * (words (drawWidth d g)).length ∧
      0 ≤ fixedProb E d coins g ∧ fixedProb E d coins g ≤ 1) ∧
    (∀ (d : Config), seedLoss (usage d) (profile d.p) =
      (loss d : ℚ) / population d.p) ∧
    (∀ (d : Config) (coins : List Strategy), Admitted d → 0 < coins.length →
      |sampled d coins - independent d coins| ≤
        min 1 (seedLoss (usage d) (profile d.p))) := QRCS.SCB.Quant.probabilities

#print axioms QRCS.SCB.Quant.probabilities

example : (∀ (d : Config) (E : Environment) (a : Strategy) (x : Bytes)
      (g : Bool) (s b : ℕ),
      (observe E d a x).trace.length + privateCalls d g ≤ (budget d g s b).calls ∧
      ((observe E d a x).trace.map cost).sum + b ≤ (budget d g s b).bytes) ∧
    (∀ (d : Config) (s b : ℕ), (budget d true s b).calls = d.q + 2 * d.cpu + 2 ∧
      (budget d false s b).calls = d.q ∧ (usage d).limit.calls = d.q) ∧
    (∀ (d : Config) (w k : ℕ),
      ((w : ℚ) / population d.p + seedLoss (usage d) (profile d.p) ≤ 1 / 2 ^ k ↔
        (w + loss d) * 2 ^ k ≤ population d.p)) ∧
    (∀ (d : Config) (w k : ℕ),
      ((w + loss d) * 2 ^ k ≤ population d.p ↔
        fits d w k ∧ d.q ≤ queryCap d w k)) := QRCS.SCB.Quant.limits

#print axioms QRCS.SCB.Quant.limits

example : ∀ (E : Environment) (d : Config) (coins : List Strategy) (b : Billing)
      (eligible : Bool → ℕ → List Strategy → Prop) (δ : Bool → ℚ),
      Admitted d → 0 < coins.length →
      (∀ g, eligible g (chargeFor d b g) coins) →
      Replacement E d b eligible δ →
      advantage E d coins ≤ ceiling (usage d) (gaps δ) (.seedConcrete (profile d.p)) ∧
      advantage E d coins ≤ min 1 (δ true + δ false + (loss d : ℚ) / population d.p) ∧
      (∀ k : ℕ, (δ true + δ false + (loss d : ℚ) / population d.p) * 2 ^ k ≤ 1 →
        advantage E d coins ≤ 1 / 2 ^ k) ∧
      (∀ w k : ℕ, δ true + δ false ≤ (w : ℚ) / population d.p →
        fits d w k → d.q ≤ queryCap d w k → advantage E d coins ≤ 1 / 2 ^ k) := QRCS.SCB.Quant.transfer

#print axioms QRCS.SCB.Quant.transfer

example : (∀ p : Profile,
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
      advantage E d coins ≤ 1 / 2 ^ target d.p) := QRCS.SCB.Quant.examples

#print axioms QRCS.SCB.Quant.examples

end
end QRCS.SCB.Quant
