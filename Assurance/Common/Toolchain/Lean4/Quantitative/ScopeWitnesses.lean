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

import QuantitativeBounds

/-! QSA-LEAN-05. Illustrative rational checks and a point-mass experiment.
The examples supply no numerical premise about any deployed primitive. -/
set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.Quantitative
noncomputable section
open scoped Classical

def sampleBudget : Budget := ⟨5, 2, 4, 1, 1, 136⟩

private def point (a : Prop) : ℚ := if a then 1 else 0

private theorem point_range (a : Prop) : 0 ≤ point a ∧ point a ≤ 1 := by
  unfold point
  split <;> norm_num

/-- Actual tests are eligible, with the budget attained. Both measures are
the same point mass. A positive allowance demonstrates slack. -/
private def sample (I : Instances) (v : (f : Factor) → Interface f) : Bank where
  instanceData := I
  price := ⟨1, 1, 1, 1, 1⟩
  Test := fun _ => Unit
  evaluate := fun _ _ _ => True
  realMean := fun _ f t => point (t (v f))
  idealMean := fun _ f t => point (t (v f))
  rangeReal := fun _ _ => point_range _
  rangeIdeal := fun _ _ => point_range _
  usage := fun _ _ => sampleBudget
  allowed := fun _ _ _ => True

theorem witnesses :
    (∀ (I : Instances) (_v : (f : Factor) → Interface f),
      ∃ B : Bank, B.instanceData = I ∧ Bounded B sampleBudget (fun _ => 1 / 8) ∧
        Path B sampleBudget [.joint] 1 1) ∧
    (∀ (p : Cipher),
      factors (.auth p .online) ≠ factors (.auth p .fresh) ∧
      (8 * keyBytes p = 256 ∨ 8 * keyBytes p = 512)) ∧
    (∀ (p : Seed), (seedBytes p, rate p) = (32, 136) ∨
      (seedBytes p, rate p) = (64, 72)) ∧
    (∀ u : Usage, u.limit.checks = 0 →
      total u (fun _ => 1 / 8) .forgery = 1 / 8) ∧
    (∀ (u : Usage) (p : Seed), u.passes = 1 → u.limit.calls = 1 →
      seedLoss u p = 6 / 2 ^ (8 * seedBytes p)) ∧
    (∀ x : ℚ, x ≤ 1 / 8 + 1 / 16 + 1 / 16 → x ≤ 1 / 2 ^ (2 : ℕ)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro I v
    refine ⟨sample I v, rfl, ?_, ?_⟩
    · intro f t _ _
      change |point True - point True| ≤ (1 : ℚ) / 8
      norm_num
    · have covered : Within sampleBudget sampleBudget := by
        unfold Within
        exact ⟨le_rfl, le_rfl, le_rfl, le_rfl, le_rfl, le_rfl⟩
      have h : Path (sample I v) sampleBudget [.joint] (point True) (point True) :=
        Path.step (B := sample I v) (w := sampleBudget) (f := .joint) () covered trivial (Path.done _)
      have one : point True = 1 := by simp [point]
      rw [one] at h
      exact h
  · intro p
    cases p <;> decide
  · intro p
    cases p <;> decide
  · intro u h
    simp [total, factors, charge, remainder, h]
  · intro u p hc hq
    norm_num [seedLoss, hc, hq]
  · intro x h
    exact le_trans h (by norm_num)

end
end QRCS.Quantitative
