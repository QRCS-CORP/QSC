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

import CsxApplications

/-! QSA-LEAN-09. Bind each new export to the exact registered type. -/
set_option autoImplicit false
set_option exponentiation.threshold 2048
namespace QRCS.CSX.Quant
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
open QRCS.Quantitative (Cipher Environment Factor Prices Usage work Metric Mode
  total ceiling)
noncomputable section

example :
    (∀ p : Profile, QRCS.Quantitative.rounds (cipher p) = Pinned.rounds p ∧
      QRCS.Quantitative.keyBytes (cipher p) = tagBytes p ∧
      QRCS.Quantitative.material (cipher p) = 64 ∧
      QRCS.Quantitative.offset (cipher p) = 72 ∧ Nat.card (Tag p) = 2 ^ 512) ∧
    (∀ info : Bytes, List.ofFn (fromOctets (normalized info)) = KeyModel.effectiveName info) ∧
    (∀ (p : Profile) (e : Family) (E : Environment) (d : Domain) (m : Master p),
      pieces (rows e E) d p m = (toOctets (joint p e d m).1, toOctets (joint p e d m).2)) ∧
    (∀ (e : Family) (E : Environment) (d : Domain) (m : Pinned.Key),
      pieces (rows e E) d .csx20 m = pieces (rows e E) d .csx40 m) ∧
    (∀ (k : Pinned.Key) (n : ℕ),
      family .csx20 (toOctets k) (toOctets (nonceBytes n)) = toOctets (blockOracle .csx20 k n) ∧
      family .csx40 (toOctets k) (toOctets (nonceBytes n)) = toOctets (blockOracle .csx40 k n)) ∧
    (∀ (r : Price) (w : Fuel), paid r w = timeLimit r w ∧
      paid r w - r.setup = workLimit r w ∧
      (usage w).limit.calls = 1 + w.blocks + (w.issues + w.checks) ∧
      (usage w).limit.blocks = w.blocks ∧ (usage w).limit.checks = w.checks ∧
      (usage w).limit.bytes = w.bytes) ∧
    (∀ (p : Profile) (P : ℕ → Block) (d : Online.Rules) (w : Fuel) (a : Online.Tree p)
        (F : Online.Table w.bytes p) (side : Bool), Online.Admitted p d w Online.initial a →
      let u := Online.usage F (Online.onlineTest w.bytes P side a)
      u.genuine + u.attempts ≤ (usage w).limit.calls ∧
      u.replayed ≤ (usage w).limit.bytes ∧ u.success.toNat ≤ u.attempts ∧
      u.attempts ≤ (usage w).limit.checks) := QRCS.CSX.Quant.projection
#print axioms QRCS.CSX.Quant.projection

example :
    guessTerm 0 = 0 ∧
    (∀ a b : ℕ, a ≤ b → guessTerm a ≤ guessTerm b) ∧
    (∀ z v k : ℕ,
      ((z : ℚ) / 2 ^ 512 + guessTerm v ≤ 1 / 2 ^ k ↔ (z + v) * 2 ^ k ≤ 2 ^ 512)) ∧
    (∀ z v k : ℕ,
      ((z : ℚ) / 2 ^ 512 + guessTerm v ≤ 1 / 2 ^ k ↔ fits z k ∧ v ≤ checkCap z k)) ∧
    (∀ z k : ℕ, fits z k →
      (z : ℚ) / 2 ^ 512 + guessTerm (checkCap z k) ≤ 1 / 2 ^ k ∧
      1 / 2 ^ k < (z : ℚ) / 2 ^ 512 + guessTerm (checkCap z k + 1)) ∧
    (∀ z k : ℕ, ¬ fits z k → checkCap z k = 0 ∧
      1 / 2 ^ k < (z : ℚ) / 2 ^ 512 + guessTerm 0) := QRCS.CSX.Quant.thresholds
#print axioms QRCS.CSX.Quant.thresholds

example :
    (∀ (p : Profile) (w : Fuel) (b : Estimates),
      total (usage w) b (.privacy (cipher p)) = privacyCost w (oneShot p b) ∧
      total (usage w) b (.privacy (cipher p)) = Online.privacyLoss w (histories p b) ∧
      total (usage w) b (.auth (cipher p) .fresh) = integrityCost p w (oneShot p b) ∧
      total (usage w) b (.auth (cipher p) .online) = Online.authLoss p w (histories p b) ∧
      total (usage w) b (.ae (cipher p)) = privacyCost w (oneShot p b) +
        integrityCost p w (oneShot p b) ∧
      total (usage w) b (.ae (cipher p)) =
        primitiveAE p b + guessTerm w.checks) ∧
    (∀ (p : Profile) (b c : Estimates),
      jointGap p b = jointGap p c → streamLoss p b = streamLoss p c →
      tagGap p b .fresh = tagGap p c .fresh → oneShot p b = oneShot p c) ∧
    (∀ (p : Profile) (b c : Estimates),
      jointGap p b = jointGap p c → streamLoss p b = streamLoss p c →
      tagGap p b .online = tagGap p c .online → histories p b = histories p c) ∧
    (∀ (p : Profile) (n : ℕ), QRCS.Quantitative.switching (cipher p) n = 0) ∧
    Factor.core (cipher .csx20) ≠ Factor.core (cipher .csx40) := QRCS.CSX.Quant.accounting
#print axioms QRCS.CSX.Quant.accounting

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
      (∀ z k : ℕ, jointGap p b + tagGap p b .fresh ≤ (z : ℚ) / 2 ^ 512 →
        fits z k → w.checks ≤ checkCap z k →
        ∀ side, integrity p e d w A side ≤ 1 / 2 ^ k) ∧
      (∀ z k : ℕ, primitiveAE p b ≤ (z : ℚ) / 2 ^ 512 →
        fits z k → w.checks ≤ checkCap z k →
        advantage p e d w A true ≤ 1 / 2 ^ k) := QRCS.CSX.Quant.fresh
#print axioms QRCS.CSX.Quant.fresh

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
      (∀ z k : ℕ, jointGap p b + tagGap p b .online ≤ (z : ℚ) / 2 ^ 512 →
        fits z k → w.checks ≤ checkCap z k →
        ∀ side, Online.forgery p e d w A side ≤ 1 / 2 ^ k) := QRCS.CSX.Quant.retainedGuarantees
#print axioms QRCS.CSX.Quant.retainedGuarantees

example :
    (∀ v : ℕ, (guessTerm v ≤ 1 / 2 ^ 480 ↔ v ≤ 2 ^ 32) ∧
      guessTerm (2 ^ 32) = 1 / 2 ^ 480) ∧
    (∀ {C : Type} [Finite C] [Nonempty C] (p : Profile) (e : Family) (d : Domain)
      (w : Fuel) (r : Price) (c : Class p w) (b : Estimates) (A : C → Plan p) (k : ℕ),
      DomainOK p d w → (∀ x, Safe p d w [] (A x)) →
      (∀ x, Covered p e w r c (A x)) → Premises p e d w r c (oneShot p b) →
      (k = 128 ∨ k = 192 ∨ k = 256) → w.checks ≤ 2 ^ 32 →
      jointGap p b ≤ allowance k → streamLoss p b ≤ allowance k → tagGap p b .fresh ≤ allowance k →
      advantage p e d w A false ≤ 1 / 2 ^ k ∧
      (∀ side, integrity p e d w A side ≤ 1 / 2 ^ k) ∧
      advantage p e d w A true ≤ 1 / 2 ^ k) ∧
    (∀ {C : Type} [Finite C] [Nonempty C] (p : Profile) (e : Family) (d : Online.Rules)
      (w : Fuel) (r : Price) (c : Online.Tests p w) (b : Estimates) (A : C → Online.Tree p) (k : ℕ),
      Online.Parameters p d w → (∀ x, Online.Admitted p d w Online.initial (A x)) →
      (∀ x, Online.Covers p e w r c (A x)) → Online.Hypotheses p e d w r c (histories p b) →
      (k = 128 ∨ k = 192 ∨ k = 256) → w.checks ≤ 2 ^ 32 →
      jointGap p b ≤ allowance k → streamLoss p b ≤ allowance k → tagGap p b .online ≤ allowance k →
      Online.privacy p e d w A ≤ 1 / 2 ^ k ∧
      ∀ side, Online.forgery p e d w A side ≤ 1 / 2 ^ k) := QRCS.CSX.Quant.applications
#print axioms QRCS.CSX.Quant.applications

end
end QRCS.CSX.Quant
