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

import ScbRows

/-! QSA-LEAN-07. Keep all occurrences in finite lists. Normalize the two
retained experiments on precisely their original common product space. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.SCB.Quant
open QRCS.SCB.Ideal
open QRCS.Quantitative (Environment Seed seedBytes Usage Budget Prices work Factor
  seedLoss total ceiling)
noncomputable section

def mass (d : Config) (coins : List Strategy) :=
  (tapes d coins).length * (hidden d).length

def sampled (d : Config) (coins : List Strategy) : ℚ :=
  (hits (tapes d coins) (hidden d) (real d) : ℚ) / mass d coins

def independent (d : Config) (coins : List Strategy) : ℚ :=
  (hits (tapes d coins) (hidden d) (fun t _ => ideal d t) : ℚ) / mass d coins

/-- True selects one uniform seed, false an independent uniform challenge. -/
def drawWidth (d : Config) (g : Bool) := if g then width d.p else d.n

def fixedProb (E : Environment) (d : Config) (coins : List Strategy) (g : Bool) : ℚ :=
  let space := words (drawWidth d g)
  let decision := fun (a : Strategy) (x : Bytes) =>
    (observe E d a (if g then (release E d x).output else x)).verdict
  (hits coins space decision : ℚ) / ((coins.length * space.length : ℕ) : ℚ)

private theorem hits_le {A B : Type} (P : List A) (H : List B) (f : A → B → Bool) :
    hits P H f ≤ P.length * H.length := by
  induction P with
  | nil => simp [hits]
  | cons a tail ih =>
    change (H.filter (f a)).length + hits tail H f ≤ (tail.length + 1) * H.length
    rw [Nat.add_mul, Nat.one_mul, Nat.add_comm _ H.length]
    exact Nat.add_le_add (List.length_filter_le _ _) ih

theorem fixed_range (E : Environment) (d : Config) (coins : List Strategy) (g : Bool)
    (hc : 0 < coins.length) :
    0 < coins.length * (words (drawWidth d g)).length ∧
    0 ≤ fixedProb E d coins g ∧ fixedProb E d coins g ≤ 1 := by
  refine ⟨?_, ?_, ?_⟩
  · rw [words_length]
    exact Nat.mul_pos hc (Nat.pow_pos (by decide))
  · exact div_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)
  · exact div_le_one_of_le₀ (Nat.cast_le.mpr (hits_le _ _ _)) (Nat.cast_nonneg _)

private theorem absolute_count (x y : ℕ) :
    |(x : ℚ) - y| = (((x - y) + (y - x) : ℕ) : ℚ) := by
  rcases Nat.le_total x y with h | h
  · have hq : (x : ℚ) ≤ y := Nat.cast_le.mpr h
    rw [Nat.sub_eq_zero_of_le h, Nat.zero_add, Nat.cast_sub h,
      abs_of_nonpos (sub_nonpos.mpr hq), neg_sub]
  · have hq : (y : ℚ) ≤ x := Nat.cast_le.mpr h
    rw [Nat.sub_eq_zero_of_le h, Nat.add_zero, Nat.cast_sub h,
      abs_of_nonneg (sub_nonneg.mpr hq)]

private theorem normalize (d : Config) (coins : List Strategy) :
    |sampled d coins - independent d coins| =
      (gap (tapes d coins) (hidden d) (real d) (ideal d) : ℚ) / mass d coins := by
  have quotient (x : ℚ) : |x / (mass d coins : ℚ)| = |x| / (mass d coins : ℚ) := by
    have hp : (0 : ℚ) ≤ mass d coins := Nat.cast_nonneg _
    rcases le_total 0 x with hx | hx
    · rw [abs_of_nonneg (div_nonneg hx hp), abs_of_nonneg hx]
    · have h := div_nonneg (neg_nonneg.mpr hx) hp
      rw [neg_div] at h
      rw [abs_of_nonpos (neg_nonneg.mp h), abs_of_nonpos hx, neg_div]
  unfold sampled independent gap
  rw [← sub_div, quotient, absolute_count]

/-- The number of observer calls is distinct from the internal pass schedule. -/
def usage (d : Config) : Usage := ⟨⟨0, d.q, 0, 0, 0, d.budget⟩, 0, d.cpu⟩

theorem loss_eq (d : Config) :
    seedLoss (usage d) (profile d.p) = (loss d : ℚ) / population d.p := by
  have hp := pairs_twice (d.cpu + 2)
  have half : (d.cpu + 2) * (d.cpu + 2 - 1) / 2 = pairs (d.cpu + 2) := by omega
  have hw := (interfaces.1 d.p).1
  simp only [seedLoss, usage, hw, half, loss, population_bits, Nat.cast_pow, Nat.cast_ofNat]

theorem idealBound (d : Config) (coins : List Strategy) (hd : Admitted d)
    (hc : 0 < coins.length) :
    |sampled d coins - independent d coins| ≤ min 1 (seedLoss (usage d) (profile d.p)) := by
  have source := (QRCS.SCB.seededOutput.2.2.2.2.2 d hd).2.2.2.2.2.2 coins hc
  have bounded := source.2.2.2
  have hm : 0 < (mass d coins : ℚ) := Nat.cast_pos.mpr source.1
  have hn : 0 < population d.p := by rw [population_bits]; exact Nat.two_pow_pos _
  let G := gap (tapes d coins) (hidden d) (real d) (ideal d)
  have cross (k : ℕ) (h : min (population d.p) (loss d) ≤ k) :
      (G : ℚ) / mass d coins ≤ (k : ℚ) / population d.p := by
    apply (div_le_div_iff₀ hm (Nat.cast_pos.mpr hn)).mpr
    rw [mul_comm (k : ℚ), ← Nat.cast_mul, ← Nat.cast_mul, Nat.cast_le]
    exact Nat.le_trans bounded (Nat.mul_le_mul_left _ h)
  rw [normalize, loss_eq]
  refine le_min ?_ (cross _ (min_le_right _ _))
  have h := cross _ (min_le_left _ _)
  rw [div_self (ne_of_gt (show (0 : ℚ) < population d.p from Nat.cast_pos.mpr hn))] at h
  exact h

theorem probabilities :
    (∀ (d : Config) (coins : List Strategy), 0 < coins.length →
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
        min 1 (seedLoss (usage d) (profile d.p))) := by
  refine ⟨?_, fixed_range, loss_eq, idealBound⟩
  intro d coins hc
  have hm := mass_pos d coins hc
  have hh : 0 < (hidden d).length := by
    rw [hidden_size, population]
    exact Nat.pow_pos (Nat.pow_pos (by decide))
  refine ⟨hm, normalize _ _, ?_⟩
  unfold independent mass
  rw [ideal_hits, Nat.cast_mul, Nat.cast_mul,
    mul_div_mul_right _ _ (ne_of_gt (show (0 : ℚ) < (hidden d).length from Nat.cast_pos.mpr hh))]

end
end QRCS.SCB.Quant
