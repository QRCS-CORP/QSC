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

/-! QSA-LEAN-08. Exact integer certificates for a fixed primitive allowance,
a block budget and a full tag width. The baseline must fit even at zero checks. -/

set_option autoImplicit false
set_option exponentiation.threshold 2048
namespace QRCS.RCS.Quant
noncomputable section

def switchTerm (n : ℕ) : ℚ := (n : ℚ) * ((n - 1 : ℕ) : ℚ) / 2 ^ 257

def guessTerm (t v : ℕ) : ℚ := (v : ℚ) / 2 ^ t

/-- Numerator before any checks, with denominator 2^t times 2^257. -/
def baseCharge (w t n : ℕ) := w * 2 ^ 257 + 2 ^ t * (n * (n - 1))

def fits (w t n k : ℕ) := baseCharge w t n * 2 ^ k ≤ 2 ^ t * 2 ^ 257

def checkCap (w t n k : ℕ) :=
  (2 ^ t * 2 ^ 257 - baseCharge w t n * 2 ^ k) / (2 ^ 257 * 2 ^ k)

theorem switch_mono {a b : ℕ} (h : a ≤ b) : switchTerm a ≤ switchTerm b := by
  unfold switchTerm
  refine div_le_div_of_nonneg_right ?_ (pow_pos (by norm_num : (0 : ℚ) < 2) 257).le
  rw [← Nat.cast_mul, ← Nat.cast_mul, Nat.cast_le]
  exact Nat.mul_le_mul h (Nat.sub_le_sub_right h 1)

theorem guess_mono (t : ℕ) {a b : ℕ} (h : a ≤ b) : guessTerm t a ≤ guessTerm t b :=
  div_le_div_of_nonneg_right (Nat.cast_le.mpr h) (pow_pos (by norm_num : (0 : ℚ) < 2) t).le

private theorem common (a b c x y : ℚ) (hx : 0 < x) (hy : 0 < y) :
    a / x + b / y + c / x = (a * y + x * b + c * y) / (x * y) := by
  rw [← mul_div_mul_right a x (ne_of_gt hy), ← mul_div_mul_left b y (ne_of_gt hx),
    ← mul_div_mul_right c x (ne_of_gt hy), ← add_div, ← add_div]

theorem integerTest (w t n v k : ℕ) :
    ((w : ℚ) / 2 ^ t + switchTerm n + guessTerm t v ≤ 1 / 2 ^ k ↔
      (baseCharge w t n + v * 2 ^ 257) * 2 ^ k ≤ 2 ^ t * 2 ^ 257) := by
  have ht : (0 : ℚ) < 2 ^ t := pow_pos (by norm_num) _
  have hb : (0 : ℚ) < 2 ^ 257 := pow_pos (by norm_num) _
  have hk : (0 : ℚ) < 2 ^ k := pow_pos (by norm_num) _
  rw [switchTerm, guessTerm, common _ _ _ _ _ ht hb,
    div_le_div_iff₀ (mul_pos ht hb) hk, one_mul]
  have hc : (((((baseCharge w t n + v * 2 ^ 257) * 2 ^ k : ℕ) : ℚ) ≤
      ((2 ^ t * 2 ^ 257 : ℕ) : ℚ)) ↔
      (baseCharge w t n + v * 2 ^ 257) * 2 ^ k ≤ 2 ^ t * 2 ^ 257) := Nat.cast_le
  simpa only [baseCharge, Nat.cast_mul, Nat.cast_add, Nat.cast_pow, Nat.cast_ofNat] using hc

theorem threshold (w t n v k : ℕ) :
    ((w : ℚ) / 2 ^ t + switchTerm n + guessTerm t v ≤ 1 / 2 ^ k ↔
      fits w t n k ∧ v ≤ checkCap w t n k) := by
  have hp : 0 < 2 ^ 257 * 2 ^ k := Nat.mul_pos (Nat.two_pow_pos _) (Nat.two_pow_pos _)
  rw [integerTest, fits, checkCap, Nat.le_div_iff_mul_le hp, Nat.add_mul, Nat.mul_assoc v]
  omega

theorem thresholds :
    (switchTerm 0 = 0 ∧ switchTerm 1 = 0 ∧ ∀ t : ℕ, guessTerm t 0 = 0) ∧
    (∀ a b : ℕ, a ≤ b → switchTerm a ≤ switchTerm b) ∧
    (∀ t a b : ℕ, a ≤ b → guessTerm t a ≤ guessTerm t b) ∧
    (∀ w t n v k : ℕ,
      ((w : ℚ) / 2 ^ t + switchTerm n + guessTerm t v ≤ 1 / 2 ^ k ↔
        (baseCharge w t n + v * 2 ^ 257) * 2 ^ k ≤ 2 ^ t * 2 ^ 257)) ∧
    (∀ w t n v k : ℕ,
      ((w : ℚ) / 2 ^ t + switchTerm n + guessTerm t v ≤ 1 / 2 ^ k ↔
        fits w t n k ∧ v ≤ checkCap w t n k)) := by
  refine ⟨?_, @switch_mono, @guess_mono, integerTest, threshold⟩
  simp [switchTerm, guessTerm]

end
end QRCS.RCS.Quant
