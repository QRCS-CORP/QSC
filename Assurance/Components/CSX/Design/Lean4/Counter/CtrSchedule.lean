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

import CtrBridge
import CtrLimbs
import CtrHistory

/-! CSX-03. Relate the two-word updates, block loop and admitted call schedules. -/
set_option autoImplicit false
namespace QRCS.CSX.Counter

/-- Whole batches precede a scalar remainder. Only the first logical lane
    is stored after the vector loop. Other final lane values are discarded. -/
theorem batches (v n w : Nat) (hw : w = 2 ∨ w = 4 ∨ w = 8)
    (cap : v + charge n < 2^128) :
    let groups := n / (128 * w)
    let rest := n % (128 * w)
    charge n = groups * w + charge rest ∧
    (∀ i, i < w → ∀ j, j < groups →
      laneAt v w i j = split128 (v + j*w + i)) ∧
    laneAt v w 0 groups = split128 (v + groups*w) ∧
    ticks (laneAt v w 0 groups) (charge rest) = split128 (v + charge n) := by
  let groups := n / (128 * w)
  let rest := n % (128 * w)
  have eq : charge n = groups * w + charge rest := by
    unfold groups rest
    rw [charge_ceil, charge_ceil]
    rcases hw with rfl|rfl|rfl <;> omega
  have bound : v + groups*w < 2^128 := by omega
  have last := (batch_exact v w groups 0 hw bound (by omega)).2
  refine ⟨eq, fun i hi => (batch_exact v w groups i hw bound hi).1, last, ?_⟩
  have final := ticks_exact (v + groups*w) (charge rest) (by omega)
  rw [Nat.add_assoc, ← eq] at final
  rw [last]
  exact final

/-- Pointwise correspondence of the state words with the trace of the call. -/
theorem trace_safe (s : Pinned.Octets) (v n : Nat) (h : v + n < 2^128) :
    (List.range' v n).Nodup ∧
    ∀ k ∈ List.range' v n, v ≤ k ∧ k < v + n ∧
      value ⟨inputState s k 12, inputState s k 13⟩ = k ∧
      step ⟨inputState s k 12, inputState s k 13⟩ = split128 (k + 1) := by
  refine ⟨List.nodup_range' 1, ?_⟩
  intro k hk
  obtain ⟨i, hi, rfl⟩ := List.mem_range'.mp hk
  rw [Nat.one_mul, (input_exact s _).1, (input_exact s _).2]
  exact ⟨by omega, by omega, value_split _ (by omega), step_exact _ (by omega)⟩

theorem finish_exact (h : Host) (s : Pinned.Octets) (c : Cursor) (xs : List Chunk)
    (hv : c.nonce < 2^128) (ht : c.total < 2^64 - 1) (ok : Admitted h c xs) :
    c.nonce + consumed xs < 2^128 ∧ c.total + payload xs < 2^64 - 1 ∧
    ticks (split128 c.nonce) (consumed xs) = split128 (c.nonce + consumed xs) ∧
    (List.range' c.nonce (consumed xs)).Nodup ∧
    ∀ k ∈ List.range' c.nonce (consumed xs), c.nonce ≤ k ∧ k < c.nonce + consumed xs ∧
      value ⟨inputState s k 12, inputState s k 13⟩ = k ∧
      step ⟨inputState s k 12, inputState s k 13⟩ = split128 (k + 1) := by
  obtain ⟨bound, size⟩ := schedule_bounds h c xs hv ht ok
  exact ⟨bound, size, ticks_exact _ _ bound, trace_safe _ _ _ bound⟩

/-- The rejected call produces no output or block requests and preserves its entry cursor.
    This observation concerns the arithmetic preflight, before tag verification. -/
def attempt (h : Host) (P : Nat → Block) (c : Cursor) (x : Chunk) : Bool × Report :=
  if check h c (request x) then
    (true, prepend P c x ⟨[], [], advance c (request x)⟩)
  else (false, ⟨[], [], c⟩)

theorem rejection (h : Host) (P : Nat → Block) (c : Cursor) (x : Chunk)
    (hv : c.nonce < 2^128) :
    attempt h P c x = (false, ⟨[], [], c⟩) ↔ ¬Permitted h c (request x) := by
  unfold attempt
  rw [← check_iff _ _ _ hv]
  split <;> simp_all

/-- Both host widths are allowed when both can represent the schedule. The pad is
    the same keyed CSX output on each pre-increment state, including partial blocks. -/
theorem peer_recovery (p : Pinned.Profile) (s : Pinned.Octets) (h g : Host)
    (c : Cursor) (xs : List Chunk) (hv : c.nonce < 2^128)
    (ok : Admitted h c xs) (peer : Admitted g c xs) :
    ∃ out : List Chunk, out.map request = xs.map request ∧
      execute h (pad p s) c xs =
        some ⟨out, List.range' c.nonce (consumed xs),
          ⟨c.nonce + consumed xs, c.total + payload xs⟩⟩ ∧
      execute g (pad p s) c out =
        some ⟨xs, List.range' c.nonce (consumed xs),
          ⟨c.nonce + consumed xs, c.total + payload xs⟩⟩ := by
  obtain ⟨out, shape, enc, dec⟩ := execute_exact _ (pad p s) c xs hv ok
  exact ⟨out, shape, enc, transfer _ _ _ _ _ _ hv dec (shape_transfer _ _ _ _ shape peer)⟩

end QRCS.CSX.Counter
