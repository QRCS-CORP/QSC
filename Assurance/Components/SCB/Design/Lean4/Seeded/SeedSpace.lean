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

import SeedRun
import SeedTapes
import SeedMass

/-!
SCB-05. The two experiments share independent finite tapes. The observer
only sees the challenge and replies to its own adaptive primitive calls.
-/

set_option autoImplicit false
namespace QRCS.SCB.Ideal

/-- One decision tree per challenge. The strategy can defer using the
challenge until after an arbitrary history of oracle replies. -/
abbrev Strategy := Bytes → Plan

/-- One choice of strategy and the stream coins outside the hidden words.
The strategy has no direct access to the rest of the tape. -/
structure Tape where
  strategy : Strategy
  challenge : Bytes
  trailer : Bytes
  fills : List Bytes
  replies : List Bytes

/-- Finite product with multiplicities. A nonempty strategy list permits
arbitrary finite random tapes, including repeated choices of strategy. -/
def tapes (d : Config) (coins : List Strategy) : List Tape :=
  coins.flatMap fun a =>
    (words (spanSize d)).flatMap fun Y =>
      (words (spanSize d - width d.p)).flatMap fun tail =>
        (draws (words (spanSize d)) d.cpu).flatMap fun fs =>
          (draws (words (spanSize d)) d.q).map fun rs => ⟨a, Y, tail, fs, rs⟩

/-- One uniform seed, the named XOF prefix, then c proposed digest rows. -/
def hidden (d : Config) : List (List Bytes) :=
  draws (words (width d.p)) (d.cpu + 2)

/-- Exact number of words in a key or seed space. -/
def population (p : Profile) := 256 ^ width p

theorem population_bits (p : Profile) : population p = 2 ^ (8 * width p) := by
  rw [Nat.pow_mul]
  rfl

theorem hidden_size (d : Config) :
    (hidden d).length = (population d.p) ^ (d.cpu + 2) := by
  rw [hidden, draws_length, words_length, population]

theorem tape_size (d : Config) (coins : List Strategy) :
    (tapes d coins).length =
      coins.length * (256^spanSize d * (256^(spanSize d - width d.p) *
        ((256^spanSize d)^d.cpu * (256^spanSize d)^d.q))) := by
  simp only [tapes, List.length_flatMap, List.length_map, List.map_const',
    List.sum_replicate_nat, draws_length, words_length]

/-- Total mass is nonzero, so the ratio of counts is defined. -/
theorem mass_pos (d : Config) (coins : List Strategy) (hc : 0 < coins.length) :
    0 < (tapes d coins).length * (hidden d).length := by
  rw [tape_size, hidden_size, population]
  repeat first | apply Nat.mul_pos | apply Nat.pow_pos | exact hc | decide

theorem tape_sizes (d : Config) (coins : List Strategy) (t : Tape) (h : t ∈ tapes d coins) :
    t.challenge.length = spanSize d ∧ t.trailer.length = spanSize d - width d.p ∧
    t.fills.length = d.cpu ∧ (∀ x ∈ t.fills, x.length = spanSize d) ∧
    t.replies.length = d.q ∧ (∀ x ∈ t.replies, x.length = spanSize d) := by
  unfold tapes at h
  obtain ⟨_, _, h₁⟩ := List.mem_flatMap.mp h
  obtain ⟨Y, hy, h₂⟩ := List.mem_flatMap.mp h₁
  obtain ⟨tail, ht, h₃⟩ := List.mem_flatMap.mp h₂
  obtain ⟨fs, hf, h₄⟩ := List.mem_flatMap.mp h₃
  obtain ⟨rs, hr, rfl⟩ := List.mem_map.mp h₄
  exact ⟨(mem_words _ _).mp hy, (mem_words _ _).mp ht, draw_size _ _ _ hf, draw_width _ _ _ hf,
    draw_size _ _ _ hr, draw_width _ _ _ hr⟩

/-- An independent width-byte proposal and an independent suffix together
have exactly the distribution of a complete named cSHAKE row. -/
theorem named_uniform (d : Config) :
    (words (width d.p)).flatMap
      (fun a => (words (spanSize d - width d.p)).map (fun b => a ++ b)) = words (spanSize d) := by
  rw [words_join, Nat.add_sub_of_le (show width d.p ≤ spanSize d from Nat.le_max_left _ _)]

/-- The ideal challenge is uniform at the actual, public requested length. -/
theorem challenge_uniform (d : Config) :
    (words (spanSize d)).map (List.take d.n) =
      (words d.n).flatMap (fun a => List.replicate (256^(spanSize d - d.n)) a) := by
  apply words_prefix
  unfold spanSize
  omega

/-- The ideal challenge is sampled independently of the initially empty
public oracle. Neither the seed nor any derived keys are used here. -/
def idealView (d : Config) (t : Tape) : View :=
  play d emptyTable d.budget t.replies (t.strategy (t.challenge.take d.n))

/-- The real game retains all private oracle assignments for public calls. -/
def realView (d : Config) (t : Tape) (xs : List Bytes) : View :=
  let r := seeded d t.challenge t.trailer t.fills xs
  play d r.table d.budget t.replies (t.strategy r.output)

def real (d : Config) (t : Tape) (xs : List Bytes) : Bool := (realView d t xs).verdict
def ideal (d : Config) (t : Tape) : Bool := (idealView d t).verdict

/-- A projected match or a repeated word. Only the ideal view is inspected. -/
def exceptional (d : Config) (t : Tape) (xs : List Bytes) : Bool :=
  decide (¬ Good (guesses d (idealView d t)) xs)

/-- Every hidden coordinate is uniform over the same fixed-width space.
Collisions of proposed values are included, including seed/key coincidences. -/
def loss (d : Config) := (d.cpu + 2) * d.q + pairs (d.cpu + 2)

end QRCS.SCB.Ideal
