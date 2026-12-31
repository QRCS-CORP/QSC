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

import CtrBase

/-! CSX-03. Admission of authenticated calls and exact representability bounds. -/
set_option autoImplicit false
namespace QRCS.CSX.Counter

/-- Number of bytes on the ciphertext side of the call, including a tag at a checkpoint. -/
def space (a : Request) : Nat := a.n + if a.checkpoint then 64 else 0

/-- The size_t domain and the authenticated csx_transform_valid guards. The counter
    words at state[12] and state[13] are the low and high limbs of c.nonce.
    The ordinary transform fixes checkpoint to true. The extended call passes its flag. -/
def check (h : Host) (c : Cursor) (a : Request) : Bool :=
  decide (a.n ≤ sizeMax h ∧ a.n ≠ 0 ∧ a.n < 2^64 - 1 - c.total ∧
    a.position < 72 ∧ (a.checkpoint = false ∨ a.n ≤ sizeMax h - 64) ∧
    (c.nonce / 2^64 ≠ 2^64 - 1 ∨ charge a.n ≤ 2^64 - 1 - c.nonce % 2^64))

/-- Public arithmetic contract. A represented successor is required after the last block. -/
def Permitted (h : Host) (c : Cursor) (a : Request) : Prop :=
  0 < a.n ∧ a.position < 72 ∧ c.total + a.n < 2^64 - 1 ∧
  space a ≤ sizeMax h ∧ c.nonce + charge a.n < 2^128

/-- The cumulative count reserves UINT64_MAX as a terminal sentinel. -/
theorem byte_limit (t n : Nat) : n < 2^64 - 1 - t ↔ t + n < 2^64 - 1 := by omega

/-- The quotient, tail bit and sum fit in uint64_t on either size_t domain. -/
theorem charge_fits (h : Host) (n : Nat) (hn : n ≤ sizeMax h) : charge n < 2^64 := by
  have small := charge_le n
  have top : sizeMax h < 2^64 := by cases h <;> decide
  omega

/-- Subtracting 64 before comparing is equivalent to fitting the full ciphertext. -/
theorem space_iff (h : Host) (a : Request) :
    (a.n ≤ sizeMax h ∧ (a.checkpoint = false ∨ a.n ≤ sizeMax h - 64)) ↔
      space a ≤ sizeMax h := by
  have cap : 64 ≤ sizeMax h := by cases h <;> decide
  unfold space
  cases hf : a.checkpoint <;> simp <;> omega

/-- A single call can carry at most once. A carry out of the high word is forbidden. -/
theorem guard_blocks (v k : Nat) (hv : v < 2^128) (hk : k < 2^64) :
    (v / 2^64 ≠ 2^64 - 1 ∨ k ≤ 2^64 - 1 - v % 2^64) ↔ v + k < 2^128 := by
  omega

theorem check_iff (h : Host) (c : Cursor) (a : Request) (hv : c.nonce < 2^128) :
    check h c a = true ↔ Permitted h c a := by
  rw [check, decide_eq_true_iff, byte_limit, Permitted]
  constructor
  · rintro ⟨hn, nz, total, pos, tag, ctr⟩
    exact ⟨Nat.pos_of_ne_zero nz, pos, total, (space_iff h a).mp ⟨hn, tag⟩,
      (guard_blocks _ _ hv (charge_fits h _ hn)).mp ctr⟩
  · rintro ⟨nz, pos, total, room, endOk⟩
    obtain ⟨hn, tag⟩ := (space_iff h a).mpr room
    exact ⟨hn, Nat.ne_of_gt nz, total, pos, tag,
      (guard_blocks _ _ hv (charge_fits h _ hn)).mpr endOk⟩

theorem rejection_iff (h : Host) (c : Cursor) (a : Request) (hv : c.nonce < 2^128) :
    check h c a = false ↔ a.n = 0 ∨ 72 ≤ a.position ∨ 2^64 - 1 ≤ c.total + a.n ∨
      sizeMax h < space a ∨ 2^128 ≤ c.nonce + charge a.n := by
  rw [← Bool.not_eq_true, check_iff _ _ _ hv, Permitted]
  omega

/-- A zero-length call fails before the counter or output can be touched. -/
theorem empty_rejected (h : Host) (c : Cursor) (f : Bool) (pos : Nat) :
    check h c ⟨0, f, pos⟩ = false := by
  simp [check]

/-- The representability limit is tight for each finalize flag. -/
theorem tag_edges (h : Host) :
    space ⟨sizeMax h - 64, true, 0⟩ = sizeMax h ∧
    sizeMax h < space ⟨sizeMax h - 64 + 1, true, 0⟩ ∧
    space ⟨sizeMax h, false, 0⟩ = sizeMax h := by
  cases h <;> decide

end QRCS.CSX.Counter
