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

set_option exponentiation.threshold 512
set_option autoImplicit false

namespace QRCS.QMAC

/-- Multiply by the first k bits of b, using binary shifts and XOR addition. -/
def carryless : Nat → Nat → Nat → Nat
  | 0, _, _ => 0
  | k + 1, a, b =>
      (if b % 2 = 1 then a else 0) ^^^ carryless k (a <<< 1) (b >>> 1)

/-- Fold the high polynomial using X^256 = 1 + X^2 + X^5 + X^10. -/
def foldHigh (n : Nat) : Nat :=
  let h := n >>> 256
  n % 2^256 ^^^ h ^^^ (h <<< 2) ^^^ (h <<< 5) ^^^ (h <<< 10)

/-- A second fold removes the overflow of at most ten bits. -/
def reduce (n : Nat) := foldHigh (foldHigh n)

/-- Polynomial multiplication of two 256-bit representatives, with reduction. -/
def product (a b : Nat) := reduce (carryless 256 a b)

/-- Iterate squaring with a fixed count, starting at the supplied representative. -/
def squares : Nat → Nat → Nat
  | 0, a => a
  | k + 1, a => squares k (product a a)

/-- Each carryless step extends the available coefficient interval by at most one. -/
theorem carryless_lt (k a b w : Nat) (ha : a < 2^w) :
    carryless k a b < 2^(w+k) := by
  induction k generalizing w a b with
  | zero => exact Nat.two_pow_pos _
  | succ k ih =>
    rw [carryless]
    apply Nat.xor_lt_two_pow
    · split
      · exact Nat.lt_of_lt_of_le ha (Nat.pow_le_pow_right (by decide) (by omega))
      · exact Nat.two_pow_pos _
    · rw [show w + (k + 1) = w + 1 + k by omega]
      apply ih
      rw [Nat.shiftLeft_eq, Nat.pow_succ]
      omega

/-- The first fold of any eight-limb input has at most ten overflow bits. -/
theorem first_lt (n : Nat) (hn : n < 2^512) : foldHigh n < 2^266 := by
  have hh : n >>> 256 < 2^256 := by rw [Nat.shiftRight_eq_div_pow]; omega
  have hl : n % 2^256 < 2^256 := Nat.mod_lt _ (Nat.two_pow_pos _)
  unfold foldHigh
  dsimp only
  repeat' apply Nat.xor_lt_two_pow
  all_goals try rw [Nat.shiftLeft_eq]
  all_goals omega

/-- The second contribution occupies only bits 0 through 19. -/
theorem overflow_lt (h : Nat) (hh : h < 2^10) :
    h ^^^ (h <<< 2) ^^^ (h <<< 5) ^^^ (h <<< 10) < 2^20 := by
  repeat' apply Nat.xor_lt_two_pow
  all_goals try rw [Nat.shiftLeft_eq]
  all_goals omega

/-- Two folds return a canonical 256-bit representative for all 512-bit inputs. -/
theorem reduce_lt (n : Nat) (hn : n < 2^512) : reduce n < 2^256 := by
  have hh : foldHigh n >>> 256 < 2^10 := by
    have := first_lt n hn
    rw [Nat.shiftRight_eq_div_pow]
    omega
  unfold reduce
  rw [foldHigh]
  dsimp only
  rw [Nat.xor_assoc, Nat.xor_assoc, Nat.xor_assoc]
  apply Nat.xor_lt_two_pow (Nat.mod_lt _ (Nat.two_pow_pos _))
  have hw := overflow_lt _ hh
  simp only [Nat.xor_assoc] at hw ⊢
  exact Nat.lt_trans hw (by decide)

/-- The product cannot lose information through truncation of the reduced output. -/
theorem product_lt (a b : Nat) (ha : a < 2^256) : product a b < 2^256 :=
  reduce_lt _ (carryless_lt 256 a b 256 ha)

/-- At step 128 of Frobenius, the coordinate of X in the quotient has this encoding. -/
def halfway : Nat := 0x2220d78c13d87c2ffc1c5bd25e53444bc74da1980d2519c9d41f22f67f2f9863

/-- Public Bézout witness for the sole prime divisor of the extension degree. -/
def witness : Nat := 0x41d07da235f08b92d026035887191e2fd91148129c622b9bd3caaa61ed5af509

set_option maxHeartbeats 3000000 in
theorem first128 : squares 128 2 = halfway := by decide +kernel

set_option maxHeartbeats 3000000 in
theorem last128 : squares 128 halfway = 2 := by decide +kernel

theorem inverseCheck : product (halfway ^^^ 2) witness = 1 := by decide +kernel

end QRCS.QMAC
