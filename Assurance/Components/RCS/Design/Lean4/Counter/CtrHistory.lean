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

import CtrCalls

/-! RCS-03. Whole-schedule bounds, serialized successors and matching peer calls. -/

set_option autoImplicit false
namespace QRCS.RCS.Counter
open QRCS.RCS.Model

theorem schedule_bounds (e : Env) (c : Cursor) (xs : List Chunk)
    (hv : c.nonce < 2^256) (ht : c.total ≤ 2^64 - 42) (ok : Admitted e c xs) :
    c.nonce + consumed xs < 2^256 ∧ c.total + payload xs ≤ 2^64 - 42 := by
  induction xs generalizing c with
  | nil => exact ⟨hv, ht⟩
  | cons x xs ih =>
    rw [Admitted] at ok
    have bounds := ih (advance c (request x)) ok.1.2.2.2.2 ok.1.2.2.1 ok.2
    simpa only [advance, request, consumed, payload, List.map_cons, List.sum_cons,
      Nat.add_assoc] using bounds

/-- Every used counter has a representable successor, even for a short tail. -/
theorem trace_safe (v n : Nat) (h : v + n < 2^256) :
    (List.range' v n).Nodup ∧
    ∀ k ∈ List.range' v n, v ≤ k ∧ k < v + n ∧
      decode (List.ofFn (counterBlock k)) = k ∧
      increment (List.ofFn (counterBlock k)) = List.ofFn (counterBlock (k + 1)) := by
  refine ⟨List.nodup_range' 1, ?_⟩
  intro k hk
  obtain ⟨i, hi, rfl⟩ := List.mem_range'.mp hk
  rw [Nat.one_mul]
  exact ⟨by omega, by omega, block_decode _ (by omega), block_step _ (by omega)⟩

/-- Admission depends on the per-call metadata, never the actual payload bytes. -/
theorem shape_transfer (e : Env) (c : Cursor) (xs ys : List Chunk)
    (shape : ys.map request = xs.map request) (ok : Admitted e c xs) : Admitted e c ys := by
  induction xs generalizing c ys with
  | nil =>
    cases ys
    · trivial
    · simp at shape
  | cons x xs ih =>
    cases ys with
    | nil => simp at shape
    | cons y ys =>
      simp only [List.map_cons, List.cons.injEq] at shape
      rw [Admitted] at ok
      rw [Admitted, shape.1]
      exact ⟨ok.1, ih _ _ shape.2 ok.2⟩

/-- Two accepting environments can differ in storage form or size_t width. -/
theorem transfer (e f : Env) (P : Nat → Block) (c : Cursor) (xs : List Chunk) (r : Report)
    (hv : c.nonce < 2^256) (yes : execute e P c xs = some r) (ok : Admitted f c xs) :
    execute f P c xs = some r := by
  induction xs generalizing c r with
  | nil => exact yes
  | cons x xs ih =>
    rw [Admitted] at ok
    rw [execute] at yes
    rw [execute, ite_eq_left ((check_iff _ _ _ hv).mpr ok.1)]
    split at yes
    · obtain ⟨tail, htail, eq⟩ := Option.map_eq_some_iff.mp yes
      rw [ih _ _ ok.1.2.2.2.2 htail ok.2, Option.map_some, eq]
    · contradiction

/-- Distinct public chunk boundaries can change the total charge. -/
theorem charge_examples :
    [0, 1, 31, 32, 33].map charge = [0, 1, 1, 1, 2] ∧
    ([0, 1, 31, 32, 33].map charge).sum = 5 ∧
    charge 1 + charge 31 = 2 ∧ charge 32 = 1 := by decide

end QRCS.RCS.Counter
