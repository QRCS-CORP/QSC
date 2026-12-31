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

import FreshHybrid

/-! RCS-05. Fair challenge bit, independent adversary coins, capped
privacy and integrity bounds, and the authenticated-encryption composition. -/
set_option autoImplicit false
namespace QRCS.RCS.Fresh
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter
noncomputable section

/-- The challenge bit and master key are independent and uniform.
For live=false all verification replies are rejections. -/
def correct (p : Profile) (e : Family) (d : Domain) (w : Fuel)
    (a : Plan p) (live : Bool) : ℚ :=
  avg (fun b : Bool => prob (fun m : Master p =>
    let k := joint p e d m
    play (blockOracle p k.1) (tagOracle p e k.2 (L := w.bytes)) b live [] a = b))

theorem fair_correct (p : Profile) (e : Family) (d : Domain) (w : Fuel)
    (a : Plan p) (live : Bool) :
    correct p e d w a live =
      (realGuess p e d w a true live + (1 - realGuess p e d w a false live)) / 2 := by
  unfold correct
  rw [fair_mean, realGuess, realGuess, ← prob_not]
  simp only [guessTest, Bool.not_eq_true]

private theorem correct_range (p : Profile) (e : Family) (d : Domain) (w : Fuel)
    (a : Plan p) (live : Bool) : 0 ≤ correct p e d w a live ∧ correct p e d w a live ≤ 1 := by
  have h (b : Bool) : 0 ≤ realGuess p e d w a b live ∧ realGuess p e d w a b live ≤ 1 :=
    prob_range _
  rw [fair_correct]
  constructor <;> linarith [h true, h false]

private theorem half_bound (p : Profile) (e : Family) (d : Domain) (w : Fuel)
    (a : Plan p) (live : Bool) (x R : ℚ)
    (h : ∀ b, |realGuess p e d w a b live - x| ≤ R) :
    |correct p e d w a live - 1/2| ≤ min (1/2) R := by
  have u := correct_range p e d w a live
  have v := abs_le.mp (h true)
  have z := abs_le.mp (h false)
  rw [fair_correct] at u ⊢
  apply le_min <;> apply abs_le.mpr <;> constructor <;> linarith

theorem fixed_bounds (p : Profile) (e : Family) (d : Domain) (w : Fuel) (r : Price)
    (c : Class p w) (g : Gaps) (a : Plan p)
    (domain : DomainOK p d w) (safe : Safe p d w [] a)
    (cov : Covered p e w r c a) (hyp : Premises p e d w r c g) :
    |correct p e d w a false - 1/2| ≤ min (1/2) (privacyCost w g) ∧
    (∀ b, realAccept p e d w a b ≤ min 1 (integrityCost p w g)) ∧
    |correct p e d w a true - 1/2| ≤ min (1/2) (privacyCost w g + integrityCost p w g) := by
  have hidden := fun b => hide_step p e d w r c g a b domain safe cov hyp
  have auth := fun b => auth_step p e d w r c g a b safe cov hyp
  refine ⟨half_bound _ _ _ _ _ _ _ _ hidden, fun b => le_min (prob_range _).2 (auth b),
    half_bound _ _ _ _ _ _ (baseline p e w a) _ ?_⟩
  intro b
  rw [add_comm]
  exact (abs_sub_le _ (realGuess p e d w a b false) _).trans
    (add_le_add ((compose_step _ _ _ _ _ _).trans (auth b)) (hidden b))

variable {C : Type} [Finite C]

/-- Absolute excess correct-guess probability over one half. -/
def advantage (p : Profile) (e : Family) (d : Domain) (w : Fuel)
    (A : C → Plan p) (live : Bool) : ℚ :=
  |avg (fun x => correct p e d w (A x) live) - 1/2|

def integrity (p : Profile) (e : Family) (d : Domain) (w : Fuel)
    (A : C → Plan p) (b : Bool) : ℚ :=
  avg (fun x => realAccept p e d w (A x) b)

/-- The simulator may be nonuniform in its independent tape. The same
primitive bounds must cover all tapes and both choices of challenge. -/
theorem security [Nonempty C] (p : Profile) (e : Family) (d : Domain) (w : Fuel)
    (r : Price) (c : Class p w) (g : Gaps) (A : C → Plan p)
    (domain : DomainOK p d w) (safe : ∀ x, Safe p d w [] (A x))
    (cov : ∀ x, Covered p e w r c (A x)) (hyp : Premises p e d w r c g) :
    (∀ x, Affordable r (workLimit r w) (A x)) ∧
    advantage p e d w A false ≤ min (1/2) (privacyCost w g) ∧
    (∀ b, integrity p e d w A b ≤ min 1 (integrityCost p w g)) ∧
    advantage p e d w A true ≤ min (1/2) (privacyCost w g + integrityCost p w g) := by
  have hx := fun x => fixed_bounds p e d w r c g (A x) domain (safe x) (cov x) hyp
  refine ⟨fun x => cost_bound p d r w [] _ (safe x), ?_,
    fun b => avg_bound _ _ (fun x => (hx x).2.1 b), ?_⟩
  · unfold advantage
    simpa only [avg_const] using avg_gap (fun x => correct p e d w (A x) false)
      (fun _ => 1/2) (min (1/2) (privacyCost w g)) (fun x => (hx x).1)
  · unfold advantage
    simpa only [avg_const] using avg_gap (fun x => correct p e d w (A x) true)
      (fun _ => 1/2) (min (1/2) (privacyCost w g + integrityCost p w g)) (fun x => (hx x).2.2)

end
end QRCS.RCS.Fresh
