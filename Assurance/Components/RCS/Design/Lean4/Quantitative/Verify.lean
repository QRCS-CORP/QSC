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

import RcsApplications

/-! QSA-LEAN-08. Bind each new export to the exact registered type. -/
set_option autoImplicit false
set_option exponentiation.threshold 2048
namespace QRCS.RCS.Quant
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Fresh
open QRCS.Quantitative (Cipher Environment Factor Prices Usage work Metric Mode
  total ceiling switching)
noncomputable section

example :
    (∀ p : Profile, QRCS.Quantitative.rounds (cipher p) = rounds p ∧
      QRCS.Quantitative.keyBytes (cipher p) = keyBytes p ∧
      QRCS.Quantitative.keyBytes (cipher p) = tagBytes p ∧
      QRCS.Quantitative.keyBytes (cipher p) = macBytes p ∧
      QRCS.Quantitative.material (cipher p) = expanded p ∧
      QRCS.Quantitative.offset (cipher p) = macOffset p ∧
      (bits p = 256 ∨ bits p = 512) ∧ Nat.card (Tag p) = 2 ^ bits p) ∧
    (∀ (p : Profile) (e : Family) (E : Environment) (d : Domain) (m : Master p),
      (∀ (i : Fin (rounds p + 1)) (j : Fin 32),
        (pieces (rows e E) d p m).1 ⟨32 * i.val + j.val, (round_read p (seed p e d m) i j).1⟩ =
          encode ((joint p e d m).1 i j)) ∧
      (∀ j, (pieces (rows e E) d p m).2 j = encode ((joint p e d m).2 j))) ∧
    (∀ (r : Price) (w : Fuel), paid r w = timeLimit r w ∧
      paid r w - r.setup = workLimit r w ∧
      (usage w).limit.calls = 1 + w.blocks + (w.issues + w.checks) ∧
      (usage w).limit.blocks = w.blocks ∧ (usage w).limit.checks = w.checks ∧
      (usage w).limit.bytes = w.bytes) := QRCS.RCS.Quant.projection
#print axioms QRCS.RCS.Quant.projection

example :
    (switchTerm 0 = 0 ∧ switchTerm 1 = 0 ∧ ∀ t : ℕ, guessTerm t 0 = 0) ∧
    (∀ a b : ℕ, a ≤ b → switchTerm a ≤ switchTerm b) ∧
    (∀ t a b : ℕ, a ≤ b → guessTerm t a ≤ guessTerm t b) ∧
    (∀ w t n v k : ℕ,
      ((w : ℚ) / 2 ^ t + switchTerm n + guessTerm t v ≤ 1 / 2 ^ k ↔
        (baseCharge w t n + v * 2 ^ 257) * 2 ^ k ≤ 2 ^ t * 2 ^ 257)) ∧
    (∀ w t n v k : ℕ,
      ((w : ℚ) / 2 ^ t + switchTerm n + guessTerm t v ≤ 1 / 2 ^ k ↔
        fits w t n k ∧ v ≤ checkCap w t n k)) := QRCS.RCS.Quant.thresholds
#print axioms QRCS.RCS.Quant.thresholds

example :
    (∀ (p : Profile) (w : Fuel) (b : Estimates),
      total (usage w) b (.privacy (cipher p)) = privacyCost w (oneShot p b) ∧
      total (usage w) b (.privacy (cipher p)) = Online.privacyLoss w (histories p b) ∧
      total (usage w) b (.auth (cipher p) .fresh) = integrityCost p w (oneShot p b) ∧
      total (usage w) b (.auth (cipher p) .online) = Online.authLoss p w (histories p b) ∧
      total (usage w) b (.ae (cipher p)) = privacyCost w (oneShot p b) +
        integrityCost p w (oneShot p b) ∧
      total (usage w) b (.ae (cipher p)) =
        primitiveAE p b + switchTerm w.blocks + guessTerm (bits p) w.checks) ∧
    (∀ (p : Profile) (b c : Estimates),
      jointGap p b = jointGap p c → coreGap p b = coreGap p c →
      tagGap p b .fresh = tagGap p c .fresh → oneShot p b = oneShot p c) ∧
    (∀ (p : Profile) (b c : Estimates),
      jointGap p b = jointGap p c → coreGap p b = coreGap p c →
      tagGap p b .online = tagGap p c .online → histories p b = histories p c) := QRCS.RCS.Quant.accounting
#print axioms QRCS.RCS.Quant.accounting

example :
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
        advantage p e d w A true ≤ 1 / 2 ^ k) := QRCS.RCS.Quant.fresh
#print axioms QRCS.RCS.Quant.fresh

example :
    ∀ {C : Type} [Finite C] [Nonempty C] (p : Profile) (e : Family) (d : Online.Rules)
      (w : Fuel) (r : Price) (c : Online.Tests p w) (b : Estimates) (A : C → Online.Tree p),
      Online.Parameters p d w → (∀ x, Online.Admitted p d w Online.initial (A x)) →
      (∀ x, Online.Covers p e w r c (A x)) → Online.Hypotheses p e d w r c (histories p b) →
      (∀ x, Online.Pays r (paid r w - r.setup) (A x)) ∧
      Online.privacy p e d w A ≤ ceiling (usage w) b (.privacy (cipher p)) ∧
      (∀ side, Online.forgery p e d w A side ≤ ceiling (usage w) b (.auth (cipher p) .online)) ∧
      (∀ k : ℕ, total (usage w) b (.privacy (cipher p)) * 2 ^ k ≤ 1 →
        Online.privacy p e d w A ≤ 1 / 2 ^ k) ∧
      (∀ z k : ℕ, jointGap p b + tagGap p b .online ≤ (z : ℚ) / 2 ^ bits p →
        fits z (bits p) 0 k → w.checks ≤ checkCap z (bits p) 0 k →
        ∀ side, Online.forgery p e d w A side ≤ 1 / 2 ^ k) := QRCS.RCS.Quant.retained
#print axioms QRCS.RCS.Quant.retained

example :
    (∀ (p : Profile) (w : Fuel), w.blocks ≤ 2 ^ 32 → w.checks ≤ 2 ^ 32 →
      switchTerm w.blocks < 1 / 2 ^ 193 ∧
      guessTerm (bits p) w.checks ≤ 1 / 2 ^ tagExponent p ∧
      guessTerm (bits p) w.checks ≤ 1 / 2 ^ 224 ∧
      switchTerm w.blocks + guessTerm (bits p) w.checks < 1 / 2 ^ 192) ∧
    (∀ {C : Type} [Finite C] [Nonempty C] (p : Profile) (e : Family) (d : Domain)
      (w : Fuel) (r : Price) (c : Class p w) (b : Estimates) (A : C → Plan p) (k : ℕ),
      DomainOK p d w → (∀ x, Safe p d w [] (A x)) →
      (∀ x, Covered p e w r c (A x)) → Premises p e d w r c (oneShot p b) →
      (k = 128 ∨ k = 192) → w.blocks ≤ 2 ^ 32 → w.checks ≤ 2 ^ 32 →
      jointGap p b ≤ allowance k → coreGap p b ≤ allowance k → tagGap p b .fresh ≤ allowance k →
      advantage p e d w A false ≤ 1 / 2 ^ k ∧
      (∀ side, integrity p e d w A side ≤ 1 / 2 ^ k) ∧
      advantage p e d w A true ≤ 1 / 2 ^ k) ∧
    (∀ {C : Type} [Finite C] [Nonempty C] (p : Profile) (e : Family) (d : Online.Rules)
      (w : Fuel) (r : Price) (c : Online.Tests p w) (b : Estimates) (A : C → Online.Tree p) (k : ℕ),
      Online.Parameters p d w → (∀ x, Online.Admitted p d w Online.initial (A x)) →
      (∀ x, Online.Covers p e w r c (A x)) → Online.Hypotheses p e d w r c (histories p b) →
      (k = 128 ∨ k = 192) → w.blocks ≤ 2 ^ 32 → w.checks ≤ 2 ^ 32 →
      jointGap p b ≤ allowance k → coreGap p b ≤ allowance k → tagGap p b .online ≤ allowance k →
      Online.privacy p e d w A ≤ 1 / 2 ^ k ∧
      ∀ side, Online.forgery p e d w A side ≤ 1 / 2 ^ k) := QRCS.RCS.Quant.applications
#print axioms QRCS.RCS.Quant.applications

end
end QRCS.RCS.Quant
