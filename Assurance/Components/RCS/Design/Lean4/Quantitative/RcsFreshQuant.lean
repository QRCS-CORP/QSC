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

import RcsAccounting

/-! QSA-LEAN-08. Fresh RCS-05 games at the common resource prices.
The two derivation charges come from the distinct privacy and integrity tests. -/
set_option autoImplicit false
set_option exponentiation.threshold 2048
namespace QRCS.RCS.Quant
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Fresh
open QRCS.Quantitative (Cipher Environment Factor Prices Usage work Metric Mode
  total ceiling)
noncomputable section

theorem fresh :
    ∀ {C : Type} [Finite C] [Nonempty C] (p : Profile) (e : Family) (d : Domain)
      (w : Fuel) (r : Price) (c : Class p w) (b : Estimates) (A : C → Plan p),
      DomainOK p d w → (∀ x, Safe p d w [] (A x)) →
      (∀ x, Covered p e w r c (A x)) → Premises p e d w r c (oneShot p b) →
      (∀ x, Affordable r (paid r w - r.setup) (A x)) ∧
      advantage p e d w A false ≤ ceiling (usage w) b (.privacy (cipher p)) ∧
      (∀ side, integrity p e d w A side ≤ ceiling (usage w) b (.auth (cipher p) .fresh)) ∧
      advantage p e d w A true ≤ ceiling (usage w) b (.ae (cipher p)) ∧
      (∀ k : ℕ, total (usage w) b (.privacy (cipher p)) * 2 ^ k ≤ 1 →
        advantage p e d w A false ≤ 1 / 2 ^ k) ∧
      (∀ z k : ℕ, jointGap p b + tagGap p b .fresh ≤ (z : ℚ) / 2 ^ bits p →
        fits z (bits p) 0 k → w.checks ≤ checkCap z (bits p) 0 k →
        ∀ side, integrity p e d w A side ≤ 1 / 2 ^ k) ∧
      (∀ z k : ℕ, primitiveAE p b ≤ (z : ℚ) / 2 ^ bits p →
        fits z (bits p) w.blocks k → w.checks ≤ checkCap z (bits p) w.blocks k →
        advantage p e d w A true ≤ 1 / 2 ^ k) := by
  intro C _ _ p e d w r c b A valid safe cover hyp
  obtain ⟨cost, hide, auth, live⟩ :=
    QRCS.RCS.Fresh.security p e d w r c (oneShot p b) A valid safe cover hyp
  obtain ⟨u, _, j, _, a, _⟩ := accounting.1 p w b
  have h : advantage p e d w A false ≤ ceiling (usage w) b (.privacy (cipher p)) := by
    rw [ceiling, u]
    exact hide
  have f (side : Bool) :
      integrity p e d w A side ≤ ceiling (usage w) b (.auth (cipher p) .fresh) := by
    rw [ceiling, j]
    exact auth side
  have l : advantage p e d w A true ≤ ceiling (usage w) b (.ae (cipher p)) := by
    rw [ceiling, a]
    exact live
  refine ⟨?_, h, f, l, ?_, ?_, ?_⟩
  · rw [(projection.2.2 r w).2.1]
    exact cost
  · intro k hk
    exact QRCS.Quantitative.quantitative.2.2.2.2.2.1 _ _ _ _ k h hk
  · intro z k hz fit checks side
    have upper := (f side).trans (min_le_right _ _)
    rw [j_eq] at upper
    exact certifyAuth _ _ _ _ z k upper hz fit checks
  · intro z k hz fit checks
    have upper := l.trans (min_le_right _ _)
    rw [sum_eq] at upper
    exact certify _ _ _ _ _ z k upper hz fit checks

end
end QRCS.RCS.Quant
