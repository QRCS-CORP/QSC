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

import Std

/-!
SCB-05. Exact event counts for coupled experiments. Each occurrence of a
tape is one outcome, even if several tapes give the same observation.
-/

set_option autoImplicit false
namespace QRCS.SCB.Ideal

variable {α β : Type}

/-- Acceptances over the product of the public and hidden tapes. -/
def hits (P : List α) (H : List β) (f : α → β → Bool) : Nat :=
  (P.map fun a => (H.filter (f a)).length).sum

/-- Absolute difference of the two acceptance counts. Its probability
denominator is the common number P.length * H.length of tape pairs. -/
def gap (P : List α) (H : List β) (real : α → β → Bool) (ideal : α → Bool) : Nat :=
  let x := hits P H real
  let y := hits P H (fun a _ => ideal a)
  (x - y) + (y - x)

/-- The ideal experiment is independent of the entire hidden tape. -/
theorem ideal_hits (P : List α) (H : List β) (ideal : α → Bool) :
    hits P H (fun a _ => ideal a) = (P.filter ideal).length * H.length := by
  induction P with
  | nil => simp [hits]
  | cons a tail ih =>
    change (H.filter (fun _ => ideal a)).length +
      hits tail H (fun a _ => ideal a) = _
    rw [ih]
    have keep : (H.filter (fun _ => true)) = H :=
      List.filter_eq_self.mpr (fun _ _ => rfl)
    cases h : ideal a <;> simp [h, keep, Nat.succ_mul, Nat.add_comm]

/-- For fixed public randomness the acceptance counts can differ only
at a hidden outcome on which the exceptional event holds. -/
private theorem row_counts (H : List β) (f g e : β → Bool)
    (agree : ∀ b ∈ H, e b = false → f b = g b) :
    (H.filter f).length ≤ (H.filter g).length + (H.filter e).length ∧
    (H.filter g).length ≤ (H.filter f).length + (H.filter e).length := by
  induction H with
  | nil => simp
  | cons b tail ih =>
    have bounded := ih (fun x hx => agree x (List.mem_cons_of_mem b hx))
    have head := agree b List.mem_cons_self
    cases he : e b with
    | false =>
      cases hg : g b <;>
        simp only [List.filter_cons, head he, he, hg, Bool.false_eq_true, ↓reduceIte,
          List.length_cons] <;> omega
    | true =>
      cases hf : f b <;> cases hg : g b <;>
        simp only [List.filter_cons, he, hf, hg, Bool.false_eq_true, ↓reduceIte,
          List.length_cons] <;> omega

/-- Sum the two one-sided comparisons over the public tapes. -/
private theorem coupled_counts (P : List α) (H : List β) (f g bad : α → β → Bool)
    (agree : ∀ a ∈ P, ∀ b ∈ H, bad a b = false → f a b = g a b) :
    hits P H f ≤ hits P H g + hits P H bad ∧
    hits P H g ≤ hits P H f + hits P H bad := by
  induction P with
  | nil => simp [hits]
  | cons a tail ih =>
    have prior := ih (fun x hx => agree x (List.mem_cons_of_mem a hx))
    have row := row_counts H (f a) (g a) (bad a) (agree a List.mem_cons_self)
    simp only [hits, List.map_cons, List.sum_cons] at prior ⊢
    omega

/-- A bound valid for every public tape also bounds the full product. -/
private theorem product_bound (P : List α) (H : List β) (bad : α → β → Bool) (N k : Nat)
    (limit : ∀ a ∈ P, (H.filter (bad a)).length * N ≤ H.length * k) :
    hits P H bad * N ≤ (P.length * H.length) * k := by
  induction P with
  | nil => simp [hits]
  | cons a tail ih =>
    change ((H.filter (bad a)).length + hits tail H bad) * N ≤ _
    rw [List.length_cons, Nat.succ_mul, Nat.add_mul, Nat.add_mul, Nat.add_comm _ (H.length * k)]
    exact Nat.add_le_add (limit a List.mem_cons_self)
      (ih (fun x hx => limit x (List.mem_cons_of_mem a hx)))

/-- Cross-multiplied distinguishing advantage. The cap follows by counting
each exceptional tape at most once, including when the union bound exceeds one. -/
theorem gap_bound (P : List α) (H : List β) (real : α → β → Bool) (ideal : α → Bool)
    (bad : α → β → Bool) (N k : Nat)
    (agree : ∀ a ∈ P, ∀ b ∈ H, bad a b = false → real a b = ideal a)
    (limit : ∀ a ∈ P, (H.filter (bad a)).length * N ≤ H.length * k) :
    gap P H real ideal * N ≤ (P.length * H.length) * min N k := by
  have bounds := coupled_counts P H real (fun a _ => ideal a) bad agree
  have diff : gap P H real ideal ≤ hits P H bad := by
    dsimp only [gap]
    omega
  apply Nat.le_trans (Nat.mul_le_mul_right N diff)
  apply product_bound
  intro a ha
  rcases Nat.le_total N k with small | large
  · rw [Nat.min_eq_left small]
    exact Nat.mul_le_mul_right N (List.length_filter_le _ _)
  · rw [Nat.min_eq_right large]
    exact limit a ha

end QRCS.SCB.Ideal
