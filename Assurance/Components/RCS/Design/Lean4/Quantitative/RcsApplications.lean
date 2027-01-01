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

import RcsFreshQuant
import RcsHistoryQuant

/-! QSA-LEAN-08. Exact arithmetic at a sample maximum of 2^32 encryption
blocks and 2^32 verification attempts. The two targets apply to every profile.
The primitive ceilings in these implications are hypothetical. -/
set_option autoImplicit false
set_option exponentiation.threshold 2048
namespace QRCS.RCS.Quant
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Fresh
open QRCS.Quantitative (Cipher Environment Factor Prices Usage work Metric Mode
  total ceiling)
noncomputable section

def allowance (k : ℕ) : ℚ := 1 / 2 ^ (k + 4)

def tagExponent (p : Profile) : ℕ := bits p - 32

theorem residual (p : Profile) (w : Fuel) (hn : w.blocks ≤ 2 ^ 32)
    (hv : w.checks ≤ 2 ^ 32) :
    switchTerm w.blocks < 1 / 2 ^ 193 ∧
    guessTerm (bits p) w.checks ≤ 1 / 2 ^ tagExponent p ∧
    guessTerm (bits p) w.checks ≤ 1 / 2 ^ 224 ∧
    switchTerm w.blocks + guessTerm (bits p) w.checks < 1 / 2 ^ 192 := by
  have s : switchTerm w.blocks < 1 / 2 ^ 193 :=
    lt_of_le_of_lt (switch_mono hn) (by norm_num [switchTerm])
  have g := guess_mono (bits p) hv
  have bound : guessTerm (bits p) (2 ^ 32) = 1 / 2 ^ tagExponent p ∧
      (1 : ℚ) / 2 ^ tagExponent p ≤ 1 / 2 ^ 224 := by
    cases p <;> norm_num [guessTerm, tagExponent, bits, tagBytes]
  rw [bound.1] at g
  have small := g.trans bound.2
  exact ⟨s, g, small, lt_of_le_of_lt (add_le_add s.le small) (by norm_num)⟩

private theorem arithmetic (k : ℕ) (hk : k = 128 ∨ k = 192) :
    allowance k + allowance k + 1 / 2 ^ 193 ≤ 1 / 2 ^ k ∧
    allowance k + allowance k + 1 / 2 ^ 224 ≤ 1 / 2 ^ k ∧
    (allowance k + allowance k) + (allowance k + allowance k) +
      1 / 2 ^ 193 + 1 / 2 ^ 224 ≤ 1 / 2 ^ k := by
  rcases hk with rfl | rfl <;> norm_num [allowance]

private theorem bounds (p : Profile) (w : Fuel) (b : Estimates) (m : Mode) (k : ℕ)
    (hk : k = 128 ∨ k = 192) (hn : w.blocks ≤ 2 ^ 32) (hv : w.checks ≤ 2 ^ 32)
    (hd : jointGap p b ≤ allowance k) (hp : coreGap p b ≤ allowance k)
    (ht : tagGap p b m ≤ allowance k) :
    ceiling (usage w) b (.privacy (cipher p)) ≤ 1 / 2 ^ k ∧
    ceiling (usage w) b (.auth (cipher p) m) ≤ 1 / 2 ^ k ∧
    (m = .fresh → ceiling (usage w) b (.ae (cipher p)) ≤ 1 / 2 ^ k) := by
  obtain ⟨s, _, g, _⟩ := residual p w hn hv
  obtain ⟨u, j, a⟩ := arithmetic k hk
  refine ⟨le_trans (min_le_right _ _) ?_, le_trans (min_le_right _ _) ?_, ?_⟩
  · rw [u_eq]
    exact le_trans (add_le_add (add_le_add hd hp) s.le) u
  · rw [j_eq]
    exact le_trans (add_le_add (add_le_add hd ht) g) j
  · intro hm
    subst m
    refine le_trans (min_le_right _ _) ?_
    rw [sum_eq, primitiveAE]
    exact le_trans (add_le_add (add_le_add (add_le_add (add_le_add hd hp)
      (add_le_add hd ht)) s.le) g) a

theorem applications :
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
      ∀ side, Online.forgery p e d w A side ≤ 1 / 2 ^ k) := by
  refine ⟨residual, ?_, ?_⟩
  · intro C _ _ p e d w r c b A k valid safe cov hyp hk hn hv hd hp ht
    obtain ⟨_, hide, auth, live, _⟩ := fresh p e d w r c b A valid safe cov hyp
    obtain ⟨u, j, a⟩ := bounds p w b .fresh k hk hn hv hd hp ht
    exact ⟨hide.trans u, fun side => (auth side).trans j, live.trans (a rfl)⟩
  · intro C _ _ p e d w r c b A k valid safe cov hyp hk hn hv hd hp ht
    obtain ⟨_, hide, auth, _⟩ := retained p e d w r c b A valid safe cov hyp
    obtain ⟨u, j, _⟩ := bounds p w b .online k hk hn hv hd hp ht
    exact ⟨hide.trans u, fun side => (auth side).trans j⟩

end
end QRCS.RCS.Quant
