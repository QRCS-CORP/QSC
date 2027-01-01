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

import QuantitativeBounds

/-! QSA-LEAN-09. Exact verification budgets at a fixed primitive allowance.
All divisions in the limit use natural numbers with an explicit feasibility guard. -/
set_option autoImplicit false
set_option exponentiation.threshold 2048
namespace QRCS.CSX.Quant
noncomputable section

def guessTerm (v : ℕ) : ℚ := (v : ℚ) / 2 ^ 512

def fits (z k : ℕ) := z ≤ 2 ^ 512 / 2 ^ k

def checkCap (z k : ℕ) := 2 ^ 512 / 2 ^ k - z

theorem guess_mono {a b : ℕ} (h : a ≤ b) : guessTerm a ≤ guessTerm b :=
  div_le_div_of_nonneg_right (Nat.cast_le.mpr h) (pow_pos (by norm_num : (0 : ℚ) < 2) 512).le

theorem integerTest (z v k : ℕ) :
    ((z : ℚ) / 2 ^ 512 + guessTerm v ≤ 1 / 2 ^ k ↔ (z + v) * 2 ^ k ≤ 2 ^ 512) := by
  have ht : (0 : ℚ) < 2 ^ 512 := pow_pos (by norm_num) _
  have hk : (0 : ℚ) < 2 ^ k := pow_pos (by norm_num) _
  rw [guessTerm, ← add_div, div_le_div_iff₀ ht hk, one_mul]
  have hc : (((((z + v) * 2 ^ k : ℕ) : ℚ) ≤ ((2 ^ 512 : ℕ) : ℚ)) ↔
      (z + v) * 2 ^ k ≤ 2 ^ 512) := Nat.cast_le
  simpa only [Nat.cast_mul, Nat.cast_add, Nat.cast_pow, Nat.cast_ofNat] using hc

theorem threshold (z v k : ℕ) :
    ((z : ℚ) / 2 ^ 512 + guessTerm v ≤ 1 / 2 ^ k ↔ fits z k ∧ v ≤ checkCap z k) := by
  rw [integerTest, ← Nat.le_div_iff_mul_le (Nat.two_pow_pos k), fits, checkCap]
  omega

theorem certify (x a : ℚ) (v z k : ℕ)
    (hx : x ≤ a + guessTerm v) (ha : a ≤ (z : ℚ) / 2 ^ 512)
    (hf : fits z k) (hv : v ≤ checkCap z k) : x ≤ 1 / 2 ^ k :=
  le_trans hx (le_trans (add_le_add ha (le_refl _)) ((threshold z v k).mpr ⟨hf,hv⟩))

theorem thresholds :
    guessTerm 0 = 0 ∧
    (∀ a b : ℕ, a ≤ b → guessTerm a ≤ guessTerm b) ∧
    (∀ z v k : ℕ,
      ((z : ℚ) / 2 ^ 512 + guessTerm v ≤ 1 / 2 ^ k ↔ (z + v) * 2 ^ k ≤ 2 ^ 512)) ∧
    (∀ z v k : ℕ,
      ((z : ℚ) / 2 ^ 512 + guessTerm v ≤ 1 / 2 ^ k ↔ fits z k ∧ v ≤ checkCap z k)) ∧
    (∀ z k : ℕ, fits z k →
      (z : ℚ) / 2 ^ 512 + guessTerm (checkCap z k) ≤ 1 / 2 ^ k ∧
      1 / 2 ^ k < (z : ℚ) / 2 ^ 512 + guessTerm (checkCap z k + 1)) ∧
    (∀ z k : ℕ, ¬ fits z k → checkCap z k = 0 ∧
      1 / 2 ^ k < (z : ℚ) / 2 ^ 512 + guessTerm 0) := by
  refine ⟨by simp [guessTerm], @guess_mono, integerTest, threshold, ?_, ?_⟩
  · intro z k h
    refine ⟨(threshold _ _ _).mpr ⟨h,le_rfl⟩, lt_of_not_ge ?_⟩
    intro hnext
    exact Nat.not_succ_le_self _ ((threshold _ _ _).mp hnext).2
  · intro z k h
    refine ⟨?_, lt_of_not_ge (fun hv => h ((threshold _ _ _).mp hv).1)⟩
    unfold fits at h
    unfold checkCap
    omega

end
end QRCS.CSX.Quant
