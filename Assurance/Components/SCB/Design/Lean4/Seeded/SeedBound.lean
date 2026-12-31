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

import SeedSpace
import SeedLength

/-! SCB-05. Joint finite count for both complete experiments. -/

set_option autoImplicit false
namespace QRCS.SCB.Ideal

/-- On the complement of the counted event, every observed query, reply
branch and final decision is the same in both games. -/
theorem views_equal (d : Config) (t : Tape) (xs : List Bytes) (hx : xs ∈ hidden d)
    (no : exceptional d t xs = false) : realView d t xs = idealView d t := by
  have good : Good (guesses d (idealView d t)) xs := by
    apply Decidable.byContradiction
    intro h
    have contra : exceptional d t xs = true := decide_eq_true h
    rw [no] at contra
    contradiction
  obtain ⟨eq, free⟩ := seeded_clear d t.challenge t.trailer t.fills xs
    (guesses d (idealView d t)) (draw_size _ _ _ hx) (draw_width _ _ _ hx) good
  dsimp only [realView]
  rw [eq]
  exact play_clear d _ _ _ free

/-- Both experiments respect their resource limits, including on exceptional tapes. -/
theorem view_limits (d : Config) (coins : List Strategy) (t : Tape) (ht : t ∈ tapes d coins)
    (xs : List Bytes) (hx : xs ∈ hidden d) :
    (seeded d t.challenge t.trailer t.fills xs).output.length = d.n ∧
    (idealView d t).trace.length ≤ d.q ∧ ((idealView d t).trace.map cost).sum ≤ d.budget ∧
    (realView d t xs).trace.length ≤ d.q ∧ ((realView d t xs).trace.map cost).sum ≤ d.budget := by
  obtain ⟨hy, _, hf, hw, hr, _⟩ := tape_sizes d coins t ht
  let r := seeded d t.challenge t.trailer t.fills xs
  have l := play_limits d emptyTable d.budget t.replies (t.strategy (t.challenge.take d.n))
  have m := play_limits d r.table d.budget t.replies (t.strategy r.output)
  exact ⟨seeded_length d _ _ _ _ hy hf hw (draw_size _ _ _ hx), Nat.le_trans l.1 (Nat.le_of_eq hr),
    l.2, Nat.le_trans m.1 (Nat.le_of_eq hr), m.2⟩

/-- Condition only on public game coins. This fixes all adaptive candidates
independently of the full list of proposed private words. -/
theorem exceptional_count (d : Config) (coins : List Strategy) (t : Tape) (ht : t ∈ tapes d coins) :
    ((hidden d).filter (exceptional d t)).length * population d.p ≤ (hidden d).length * loss d := by
  have size := (tape_sizes d coins t ht).2.2.2.2.1
  have q : (guesses d (idealView d t)).length ≤ d.q := by
    rw [guesses, List.length_map]
    exact Nat.le_trans (play_limits d emptyTable d.budget t.replies
      (t.strategy (t.challenge.take d.n))).1 (Nat.le_of_eq size)
  have lim := bad_count (words (width d.p)) (guesses d (idealView d t)) (d.cpu + 2) (words_nodup _)
  rw [words_length] at lim
  exact Nat.le_trans lim (Nat.mul_le_mul_left _ (Nat.add_le_add_right (Nat.mul_le_mul_left _ q) _))

/-- The absolute difference of the acceptance probabilities, cross-multiplied
by the positive mass and the number of words. No division or rounding. -/
theorem advantage_bound (d : Config) (coins : List Strategy) :
    gap (tapes d coins) (hidden d) (real d) (ideal d) * population d.p ≤
      ((tapes d coins).length * (hidden d).length) * min (population d.p) (loss d) :=
  gap_bound (tapes d coins) (hidden d) (real d) (ideal d) (exceptional d)
    (population d.p) (loss d)
    (fun t _ xs hx h => congrArg View.verdict (views_equal d t xs hx h)) (exceptional_count d coins)

/-- At up to 2^32 public calls the bound is strictly below one on every
admitted profile and pass count, for any finite byte budget. -/
theorem small_loss (d : Config) (hd : Admitted d) (hq : d.q ≤ 2^32) :
    loss d < 2^42 ∧ 2^42 < population d.p := by
  have c : d.cpu + 2 ≤ 1002 := Nat.add_le_add_right hd.1.2.1 2
  have a := Nat.mul_le_mul c hq
  have b := Nat.mul_le_mul c (Nat.sub_le_sub_right c 1)
  rw [← pairs_twice] at b
  constructor
  · unfold loss
    omega
  · rw [population_bits]
    apply Nat.pow_lt_pow_right (by decide)
    cases d.p <;> decide

/-- A concrete legal instance of each profile, at both public cost maxima. -/
def exampleConfig (p : Profile) : Config := ⟨p, .w64, [], 1000, 128, 64, 2^32, 2^48⟩

theorem example_admitted (p : Profile) : Admitted (exampleConfig p) := by
  unfold Admitted
  cases p <;> decide

end QRCS.SCB.Ideal
