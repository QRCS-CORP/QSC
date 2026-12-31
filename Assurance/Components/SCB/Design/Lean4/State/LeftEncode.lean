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

/-! SCB-01. The size_t left encoding used by the cSHAKE customization prefix. -/

set_option autoImplicit false
namespace QRCS.SCB

/-- Low octet after zero or more byte shifts. -/
private def low (n : Nat) : Octet := ⟨n % 256, Nat.mod_lt _ (by decide)⟩

/-- Extract low digits until the remaining value fits in one byte.
The initial extraction plus seven shifts covers every 64-bit size_t. -/
private def digits : Nat → Nat → Bytes
  | 0, n => [low n]
  | f + 1, n => if n < 256 then [low n] else low n :: digits f (n / 256)

/-- Prefix the shortest positive-width big-endian representation with
a one-byte width. The input domain is 0 ≤ n < 2^64. -/
def leftEncode (n : Nat) : Bytes :=
  let d := digits 7 n
  low d.length :: d.reverse

/-- Accumulate an octet string starting at the low end. -/
private def readLow : Bytes → Nat
  | [] => 0
  | b :: bs => b.val + 256 * readLow bs

/-- Interpret big-endian digits, excluding the width octet. -/
def readBE (ds : Bytes) : Nat := readLow ds.reverse

private theorem digits_spec (f n : Nat) (h : n < 256^(f+1)) :
    1 ≤ (digits f n).length ∧ (digits f n).length ≤ f+1 ∧
    readLow (digits f n) = n ∧ n < 256^(digits f n).length ∧
    (∀ w : Nat, 0 < w → n < 256^w → (digits f n).length ≤ w) := by
  induction f generalizing n with
  | zero =>
    change n < 256 at h
    exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.mod_eq_of_lt h, h, fun _ hw _ => hw⟩
  | succ f ih =>
    rw [digits]
    split
    next hn =>
      exact ⟨Nat.le_refl _, Nat.succ_le_succ (Nat.zero_le _), Nat.mod_eq_of_lt hn, hn,
        fun _ hw _ => hw⟩
    next hn =>
      have div {u : Nat} : n / 256 < u ↔ n < u * 256 := Nat.div_lt_iff_lt_mul (by decide)
      rw [Nat.pow_succ] at h
      obtain ⟨_, size, recover, fit, minimal⟩ := ih (n / 256) (div.mpr h)
      rw [List.length_cons, readLow, recover, Nat.pow_succ]
      refine ⟨Nat.succ_le_succ (Nat.zero_le _), Nat.succ_le_succ size,
        Nat.mod_add_div n 256, div.mp fit, ?_⟩
      intro w pos hw
      cases w with
      | zero => exact False.elim ((Nat.lt_irrefl _) pos)
      | succ w =>
        apply Nat.succ_le_succ
        apply minimal
        · cases w with
          | zero => exact False.elim (hn hw)
          | succ _ => exact Nat.succ_pos _
        · rw [Nat.pow_succ] at hw
          exact div.mpr hw

/-- The prefix is exactly the byte count. Its following digits recover
the input, and no smaller positive count could hold that value. -/
theorem left_spec (n : Nat) (h : n < 2^64) :
    ∃ (k : Octet) (ds : Bytes), leftEncode n = k :: ds ∧ k.val = ds.length ∧
      1 ≤ k.val ∧ k.val ≤ 8 ∧ readBE ds = n ∧ n < 256^k.val ∧
      (∀ w : Nat, 0 < w → n < 256^w → k.val ≤ w) := by
  obtain ⟨pos, size, recover, fit, minimal⟩ := digits_spec 7 n h
  have width : (low (digits 7 n).length).val = (digits 7 n).length :=
    Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt size (by decide))
  refine ⟨low (digits 7 n).length, (digits 7 n).reverse, rfl, ?_⟩
  rw [width, List.length_reverse, readBE, List.reverse_reverse]
  exact ⟨rfl, pos, size, recover, fit, minimal⟩

end QRCS.SCB
