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

import CtrLimits
import CtrLimbs

/-! RCS-03. Exact preflight condition and little-endian state transitions. -/

set_option autoImplicit false
namespace QRCS.RCS.Counter
open QRCS.RCS.Model QRCS.RCS.Derivation

/-- The size_t guard, metadata and rate guards precede the four-word test. -/
def check (e : Env) (c : Cursor) (a : Request) : Bool :=
  decide (common e c a ∧ limbGuard (little 32 c.nonce) (charge a.n))

/-- Mathematical per-call resource and state contract. -/
def Permitted (e : Env) (c : Cursor) (a : Request) : Prop :=
  e.fields = expected (selected e) e.vector ∧
  a.position < rate (selected e) ∧ c.total + a.n ≤ 2^64 - 42 ∧
  space (selected e) a ≤ sizeMax e.host ∧ c.nonce + charge a.n < 2^256

theorem check_iff (e : Env) (c : Cursor) (a : Request) (hv : c.nonce < 2^256) :
    check e c a = true ↔ Permitted e c a := by
  rw [check, decide_eq_true_iff, common_iff]
  unfold Permitted
  have small : space (selected e) a ≤ sizeMax e.host → charge a.n < 2^64 := by
    intro h
    unfold space at h
    have := charge_le a.n
    have := host_limit e.host
    omega
  constructor
  · rintro ⟨⟨hs, hp, ht, hf⟩, hl⟩
    exact ⟨hs, hp, ht, hf, (limb_guard _ _ hv (small hf)).mp hl⟩
  · rintro ⟨hs, hp, ht, hf, hl⟩
    exact ⟨⟨hs, hp, ht, hf⟩, (limb_guard _ _ hv (small hf)).mpr hl⟩

/-- Invalid public metadata, rate position, cumulative length, tag space or
full-width successor each force rejection. -/
theorem rejection_iff (e : Env) (c : Cursor) (a : Request) (hv : c.nonce < 2^256) :
    check e c a = false ↔
      e.fields ≠ expected (selected e) e.vector ∨
      rate (selected e) ≤ a.position ∨ 2^64 - 42 < c.total + a.n ∨
      sizeMax e.host < space (selected e) a ∨ 2^256 ≤ c.nonce + charge a.n := by
  rw [← Bool.not_eq_true, check_iff _ _ _ hv, Permitted]
  by_cases hs : e.fields = expected (selected e) e.vector
  · simp only [hs, true_and, ne_eq, not_true_eq_false, false_or]
    omega
  · simp [hs]

/-- Zero payload is permitted even with no remaining nonempty block.
The caller must still meet the state, rate and cumulative length requirements. -/
theorem empty_iff (e : Env) (c : Cursor) (f : Bool) (pos : Nat) (hv : c.nonce < 2^256) :
    check e c ⟨0, f, pos⟩ = true ↔
      stateOK e ∧ pos < rate (selected e) ∧ c.total ≤ 2^64 - 42 := by
  rw [check_iff _ _ _ hv, Permitted, ← state_iff]
  have cap : space (selected e) ⟨0, f, pos⟩ ≤ sizeMax e.host := by
    cases f
    · exact Nat.zero_le _
    · simpa [space] using tag_fits (selected e) e.host
  simp only [cap, (charge_zero 0).mpr rfl, Nat.add_zero, hv, and_true]

/-- Checkpoint suffix is LE64(T + 41) after absorbing the current chunk. -/
def suffix (c : Cursor) : List Byte := little 8 (32 + (c.total + 1) + 8)

theorem suffix_exact (c : Cursor) (ht : c.total ≤ 2^64 - 42) :
    (suffix c).length = 8 ∧ decode (suffix c) = c.total + 41 := by
  rw [suffix, little_length, decode_little _ _ (by omega)]
  exact ⟨rfl, by omega⟩

/-- Advance the serialized nonce by repeated low-to-high byte increments. -/
def ticks (xs : List Byte) : Nat → List Byte
  | 0 => xs
  | n + 1 => increment (ticks xs n)

theorem ticks_exact (v n : Nat) (h : v + n < 2^256) :
    ticks (little 32 v) n = little 32 (v + n) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [ticks, ih (by omega)]
    exact increment_little 32 (v + n) h

/-- The vector fast path only advances the low limb. Under its batch
condition, every consumed offset and the stored successor agree with the
full-width integer, including the low-limb maximum. -/
theorem low_lane (v n i : Nat) (guard : n ≤ 2^64 - 1 - v % 2^64) (hi : i ≤ n) :
    (v + i) / 2^64 = v / 2^64 ∧ (v + i) % 2^64 = v % 2^64 + i := by
  omega

end QRCS.RCS.Counter
