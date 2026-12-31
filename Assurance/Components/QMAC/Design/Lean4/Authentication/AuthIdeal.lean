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

import AuthBranch
import AuthMass

/-!
QMAC-05. Induct on the remaining adaptive budget. At an issue node the
answer partitions the consistent tables. At a fresh check the first success
is covered by the current match and the continuation on a forced rejection.
-/

set_option autoImplicit false
open scoped Classical
namespace QRCS.QMAC.Auth
noncomputable section
variable {I : Type} [Finite I] {d q v : ℕ}

/-- Number of consistent ideal functions leading to a first fresh success. -/
def good (u : Inputs I) (s : History I) (a : Plan I d) : ℕ :=
  count (fun T => consistent s T ∧ wins u T s a)

/-- A tag answer selects its own next strategy and history. The sum of
the branch sizes is exactly the previous size, with no factor for q. -/
private theorem issue_step (u : Inputs I) (s : History I) (hs : legal d s)
    (i : I) (m : Bytes) (ok : valid d m) (next : Block → Plan I d)
    (ih : ∀ t r, legal d r →
      good u r (next t) * Nat.card Block ≤ count (consistent r) * (v * d)) :
    good u s (.issue i m ok next) * Nat.card Block ≤ count (consistent s) * (v * d) := by
  by_cases h : unused u s i
  · let : Fintype Block := Fintype.ofFinite _
    let answer (T : Table I) := tag (T i) m
    have hi := h i rfl
    unfold good
    rw [count_split _ answer, count_split (consistent s) answer,
      Finset.sum_mul, Finset.sum_mul]
    apply Finset.sum_le_sum
    intro t _
    have eq : consistent (record s i m t) = (fun T => consistent s T ∧ answer T = t) :=
      funext fun T => propext (record_consistent s i m t hi T)
    rw [← eq]
    refine le_trans (Nat.mul_le_mul_right _ ?_) (ih t _ (record_legal hs i m t ok))
    apply count_mono
    rintro T ⟨⟨hT, hw⟩, ht⟩
    refine ⟨(record_consistent s i m t hi T).mpr ⟨hT, ht⟩, ?_⟩
    change tag (T i) m = t at ht
    simpa only [wins, ite_eq_left h, ht] using hw
  · simp only [good, wins, ite_eq_right h, and_false, count_false, zero_mul, Nat.zero_le]

/-- An exact replay follows its public answer. All other matches are
counted before continuing down the rejection branch on the same table. -/
private theorem check_step (u : Inputs I) (s : History I) (hs : legal d s)
    (i : I) (m : Bytes) (t : Block) (ok : valid d m) (next : Bool → Plan I d)
    (ih : ∀ b, good u s (next b) * Nat.card Block ≤ count (consistent s) * (v * d)) :
    good u s (.check i m t ok next) * Nat.card Block ≤
      count (consistent s) * ((v + 1) * d) := by
  by_cases replay : s i = some (m,t)
  · have same : good u s (.check i m t ok next) = good u s (next true) := by
      simp only [good, wins, ite_eq_left replay]
    rw [same]
    exact (ih true).trans (Nat.mul_le_mul_left _ (Nat.mul_le_mul_right d (Nat.le_succ v)))
  · have part : good u s (.check i m t ok next) ≤
        count (fun T => consistent s T ∧ tag (T i) m = t) + good u s (next false) := by
      unfold good
      refine le_trans ?_ (count_union _ _)
      apply count_mono
      intro T hx
      rw [wins, ite_eq_right replay] at hx
      exact and_or_left.mp hx
    have step := branch_bound s hs i m t ok replay
    have small : (if s i = none then 1 else d) ≤ d := by
      have hm := ok.2
      split <;> omega
    have now := step.trans (Nat.mul_le_mul_left _ small)
    refine (Nat.mul_le_mul_right _ part).trans ?_
    rw [Nat.add_mul, Nat.succ_mul, Nat.mul_add, add_comm (count (consistent s) * (v * d))]
    exact Nat.add_le_add now (ih false)

/-- No independence of adaptive checks is used, including repeated inputs. -/
theorem tree_bound (u : Inputs I) (a : Plan I d) (cap : Budget q v a)
    (s : History I) (hs : legal d s) :
    good u s a * Nat.card Block ≤ count (consistent s) * (v * d) := by
  induction cap generalizing s with
  | stop => simp only [good, wins, and_false, count_false, zero_mul, Nat.zero_le]
  | issue _ ih => exact issue_step u s hs _ _ _ _ ih
  | check _ ih => exact check_step u s hs _ _ _ _ _ (fun b => ih b s hs)

/-- A random function is a uniform table on the finite set of possible
inputs. The tape is independent of it and fixed for the entire session. -/
def ideal {C : Type} (u : Inputs I) (a : C → Plan I d) : ℚ :=
  prob (fun z : C × Table I => firstFresh u (a z.1) z.2)

/-- Normalize the exact counts, including all possible independent tapes. -/
theorem ideal_bound {C : Type} [Finite C] [Nonempty C]
    (u : Inputs I) (a : C → Plan I d) (cap : ∀ c, Budget q v (a c)) :
    ideal u a ≤ min 1 (((v : ℚ) * d) / (2 : ℚ)^256) := by
  refine le_min (prob_one _) ?_
  have h := mixed_bound (fun c => firstFresh u (a c)) (v * d) (Nat.card Block)
    Nat.card_pos (by
      intro c
      have start := tree_bound u (a c) (cap c) (fun _ => none) (by simp [legal])
      have all : consistent (fun _ : I => none) = (fun _ => True) := by
        funext T
        simp [consistent, agrees]
      simp only [good, all, true_and, count_true] at start
      exact start)
  rw [block_count, Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat] at h
  exact h

end
end QRCS.QMAC.Auth
