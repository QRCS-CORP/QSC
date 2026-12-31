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

import AuthGame
import AuthExchange

/-!
QMAC-05. A comparison branch records the issued tags alone. The proof
counts all ideal tables that agree with these disclosures. No conditioning
on successful or failed verification outcomes is required.
-/

set_option autoImplicit false
open scoped Classical
namespace QRCS.QMAC.Auth
noncomputable section
variable {I : Type} {d : ℕ}

/-- Every disclosed message lies within the byte and frame limits. -/
def legal (d : ℕ) (s : History I) : Prop :=
  ∀ i a b, s i = some (a, b) → valid d a

/-- The ideal tables consistent with precisely the disclosed tags. -/
def consistent (s : History I) (T : Table I) : Prop :=
  ∀ i, agrees (s i) (T i)

theorem record_legal {s : History I} (hs : legal d s) (i : I) (m : Bytes) (t : Block)
    (hm : valid d m) : legal d (record s i m t) := by
  intro j a b hj
  by_cases e : j = i
  · subst j
    simp only [record, Function.update_self, Option.some.injEq, Prod.mk.injEq] at hj
    exact hj.1 ▸ hm
  · rw [record, Function.update_of_ne e] at hj
    exact hs _ _ _ hj

/-- Partitioning by the actual oracle response exactly extends the history. -/
theorem record_consistent (s : History I) (i : I) (m : Bytes) (t : Block)
    (hi : s i = none) (T : Table I) :
    consistent (record s i m t) T ↔ consistent s T ∧ tag (T i) m = t := by
  constructor
  · intro h
    refine ⟨?_, h i m t (by simp [record])⟩
    intro j
    by_cases e : j = i
    · subst j
      rw [hi]
      simp [agrees]
    · have hj := h j
      rwa [record, Function.update_of_ne e] at hj
  · rintro ⟨h, ht⟩ j
    by_cases e : j = i
    · subst j
      intro a b hh
      simp only [record, Function.update_self, Option.some.injEq, Prod.mk.injEq] at hh
      rw [← hh.1, ← hh.2]
      exact ht
    · rw [record, Function.update_of_ne e]
      exact h j

/-- Change the free coordinate in one row of the ideal function. -/
def vary (s : History I) (i : I) (T : Table I) (x : Block) : Table I :=
  Function.update T i (replaceKey (s i) (T i) x)

/-- Count one fresh check over the whole branch. An untagged input
costs one free coordinate. A tagged input costs at most d. -/
theorem branch_bound [Finite I] (s : History I) (hs : legal d s)
    (i : I) (m : Bytes) (t : Block) (hm : valid d m) (hf : s i ≠ some (m, t)) :
    count (fun T => consistent s T ∧ tag (T i) m = t) * Nat.card Block ≤
      count (consistent s) * (if s i = none then 1 else d) := by
  refine exchange_bound (consistent s) (fun T => tag (T i) m = t)
    (fun T => coord (s i) (T i)) (vary s i) _ ?_ ?_ ?_ ?_
  · intro T h x j
    by_cases e : j = i
    · subst j
      rw [vary, Function.update_self]
      exact replace_agrees _ _ _
    · rw [vary, Function.update_of_ne e]
      exact h j
  · intro T x
    rw [vary, Function.update_self, coord_replace]
  · intro T h x
    funext j
    by_cases e : j = i
    · subst j
      simp only [vary, Function.update_self]
      exact replace_inverse _ _ _ (h i)
    · simp only [vary, Function.update_of_ne e]
  · intro T _
    simp only [vary, Function.update_self]
    exact point_bound d (s i) (T i) m t hm (hs i) hf

end
end QRCS.QMAC.Auth
