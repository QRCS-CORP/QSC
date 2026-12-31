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

import Octet

/-!
SCB-05. A uniform finite byte string has a uniform prefix of each
admissible length. The sample lists are mathematical enumerations.
-/

set_option autoImplicit false
namespace QRCS.SCB.Ideal

/-- All byte strings of length n, in lexicographic order. -/
def words : Nat → List Bytes
  | 0 => [[]]
  | n + 1 => (List.finRange 256).flatMap fun b => (words n).map (List.cons b)

/-- Each additional byte supplies 256 possible values. -/
theorem words_length (n : Nat) : (words n).length = 256^n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [words, List.length_flatMap]
    simp only [List.length_map, ih, List.map_const', List.length_finRange,
      List.sum_replicate_nat, Nat.pow_succ, Nat.mul_comm 256]

/-- Distinct leading bytes give disjoint groups, with unique tails in each. -/
theorem words_nodup (n : Nat) : (words n).Nodup := by
  induction n with
  | zero => simp [words]
  | succ n ih =>
    rw [words, List.nodup_iff_pairwise_ne, List.pairwise_flatMap]
    constructor
    · intro a _
      rw [List.pairwise_map]
      exact List.Pairwise.imp (fun neq eq => neq (List.cons.inj eq).2) ih
    · refine List.Pairwise.imp ?_ (List.nodup_finRange 256)
      intro a b neq x hx y hy
      obtain ⟨_, _, rfl⟩ := List.mem_map.mp hx
      obtain ⟨_, _, rfl⟩ := List.mem_map.mp hy
      exact fun eq => neq (List.cons.inj eq).1

/-- Coverage is exact, including the unique empty string. -/
theorem mem_words (x : Bytes) (n : Nat) : x ∈ words n ↔ x.length = n := by
  induction n generalizing x with
  | zero => simp [words]
  | succ n ih =>
    rw [words, List.mem_flatMap]
    constructor
    · rintro ⟨a, _, ha⟩
      obtain ⟨xs, hxs, rfl⟩ := List.mem_map.mp ha
      exact congrArg Nat.succ ((ih _).mp hxs)
    · intro h
      cases x with
      | nil => contradiction
      | cons a xs =>
        exact ⟨a, List.mem_finRange a, List.mem_map.mpr
          ⟨xs, (ih xs).mpr (Nat.succ.inj h), rfl⟩⟩

/-- Every n-byte prefix of an m-byte sample occurs exactly once for
each possible suffix. This counts prefixes without an independence premise. -/
theorem words_prefix (n m : Nat) (h : n ≤ m) :
    (words m).map (List.take n) =
      (words n).flatMap (fun a => List.replicate (256^(m-n)) a) := by
  induction n generalizing m with
  | zero =>
    have zero : (List.take 0 : Bytes → Bytes) = (fun _ => []) := by
      funext x
      exact List.take_zero
    rw [zero, List.map_const', words_length, words, List.flatMap_singleton, Nat.sub_zero]
  | succ n ih =>
    cases m with
    | zero => contradiction
    | succ m =>
      rw [words, words, List.map_flatMap, List.flatMap_assoc, Nat.succ_sub_succ_eq_sub]
      apply congrArg (List.flatMap · (List.finRange 256))
      funext b
      have split : ((words m).map (List.cons b)).map (List.take (n+1)) =
          ((words m).map (List.take n)).map (List.cons b) := by
        simp only [List.map_map, Function.comp_def, List.take_succ_cons]
      rw [split, ih m (Nat.le_of_succ_le_succ h), List.map_flatMap, List.flatMap_map]
      simp only [List.map_replicate]

end QRCS.SCB.Ideal
