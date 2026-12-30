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

import Arith

/-!
QMAC-01. Word-level view of the two folds in qmac_reduce256.
Use natural numbers with explicit extraction of unsigned 64-bit limbs.
-/

set_option autoImplicit false
set_option exponentiation.threshold 512

namespace QRCS.QMAC

/-- Limb zero is the least significant word. -/
def limb (n i : Nat) := (n >>> (64*i)) % 2^64

/-- Join adjacent limbs using the two non-overlapping pieces of a left shift. -/
def splice (h i s : Nat) : Nat :=
  ((limb h i <<< s) % 2^64) ||| (if i = 0 then 0 else limb h (i-1) >>> (64-s))

/-- Three right shifts of the most significant input limb recover the overflow. -/
def spill (n : Nat) : Nat :=
  let t := limb n 7
  (t >>> 62) ^^^ (t >>> 59) ^^^ (t >>> 54)

/-- The second fold touches only the low output word. -/
def correction (v : Nat) := v ^^^ (v <<< 2) ^^^ (v <<< 5) ^^^ (v <<< 10)

/-- The result at output word i, mirroring the source's unrolled shifts. -/
def reducedWord (n i : Nat) : Nat :=
  let h := n >>> 256
  limb n i ^^^ limb h i ^^^ splice h i 2 ^^^ splice h i 5 ^^^ splice h i 10 ^^^
    (if i = 0 then correction (spill n) else 0)

private theorem limb_shift (h i s : Nat) (hs : s < 64) :
    limb (h <<< s) i = splice h i s := by
  apply Nat.eq_of_testBit_eq
  intro j
  by_cases hi : i = 0
  · subst i
    rw [splice, ite_eq_left (show (0 : Nat) = 0 by rfl), Nat.or_zero]
    simp only [limb, Nat.mul_zero, Nat.shiftRight_zero,
      Nat.testBit_mod_two_pow, Nat.testBit_shiftLeft]
    by_cases hj : j < 64
    · simp [hj, show j - s < 64 by omega]
    · simp [hj]
  · simp only [splice, ite_eq_right hi, limb, Nat.testBit_mod_two_pow, Nat.testBit_shiftRight,
      Nat.testBit_shiftLeft, Nat.testBit_or]
    by_cases hj : j < 64
    · by_cases js : j ≥ s
      · simp [hj, js, show 64*i+j ≥ s by omega, show j-s < 64 by omega,
          show ¬ (64-s+j < 64) by omega, show 64*i+j-s = 64*i+(j-s) by omega]
      · simp [hj, js, show 64*i+j ≥ s by omega, show 64-s+j < 64 by omega,
          show 64*i+j-s = 64*(i-1)+(64-s+j) by omega]
    · simp [hj, show ¬ (64-s+j < 64) by omega]

theorem overflow_eq (n : Nat) (hn : n < 2^512) : foldHigh n >>> 256 = spill n := by
  apply Nat.eq_of_testBit_eq
  intro i
  have hb (j : Nat) (h : 512 ≤ j) : n.testBit j = false :=
    Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hn (Nat.pow_le_pow_right (by decide) h))
  simp only [foldHigh, spill, limb, Nat.testBit_shiftRight, Nat.testBit_xor,
    Nat.testBit_mod_two_pow, Nat.testBit_shiftLeft]
  simp only [show ¬ (256+i < 256) by omega, show 256+i ≥ 2 by omega,
    show 256+i ≥ 5 by omega, show 256+i ≥ 10 by omega, hb _ (show 512 ≤ 256+(256+i) by omega),
    decide_true, decide_false, Bool.false_and, Bool.true_and, Bool.false_xor]
  have part (k : Nat) (hk : k ≤ 10) :
      n.testBit (256+(256+i-k)) =
        (decide (64-k+i < 64) && n.testBit (64*7+(64-k+i))) := by
    by_cases h : 64-k+i < 64
    · simp [h, show 256+(256+i-k) = 64*7+(64-k+i) by omega]
    · simp [h, hb _ (show 512 ≤ 256+(256+i-k) by omega)]
  rw [part 2 (by decide), part 5 (by decide), part 10 (by decide)]

private theorem limb_xor (a b i : Nat) :
    limb (a ^^^ b) i = limb a i ^^^ limb b i := by
  apply Nat.eq_of_testBit_eq
  intro j
  simp only [limb, Nat.testBit_mod_two_pow, Nat.testBit_shiftRight, Nat.testBit_xor]
  by_cases h : j < 64 <;> simp [h]

private theorem limb_low (a i : Nat) (hi : i < 4) : limb (a % 2^256) i = limb a i := by
  apply Nat.eq_of_testBit_eq
  intro j
  simp only [limb, Nat.testBit_mod_two_pow, Nat.testBit_shiftRight]
  by_cases h : j < 64
  · simp [h, show 64*i+j < 256 by omega]
  · simp [h]

/-- For every possible eight-word input, each of the four output words agrees
with the cross-word shifts and the single low-word correction. -/
theorem limb_reduction (n i : Nat) (hn : n < 2^512) (hi : i < 4) :
    limb (reduce n) i = reducedWord n i := by
  have hs : spill n < 2^10 := by
    rw [← overflow_eq n hn, Nat.shiftRight_eq_div_pow]
    have := first_lt n hn
    omega
  have hc : correction (spill n) < 2^20 := overflow_lt _ hs
  have hw : limb (correction (spill n)) i = if i = 0 then correction (spill n) else 0 := by
    by_cases he : i = 0
    · subst i
      simp [limb, Nat.mod_eq_of_lt (show correction (spill n) < 2^64 by omega)]
    · rw [ite_eq_right he, limb, Nat.shiftRight_eq_zero _ _ (Nat.lt_of_lt_of_le hc
        (Nat.pow_le_pow_right (by decide) (by omega))), Nat.zero_mod]
  have eq : reduce n = foldHigh n % 2^256 ^^^ correction (spill n) := by
    rw [reduce, foldHigh, ← overflow_eq n hn]
    simp only [correction, Nat.xor_assoc]
  rw [eq, limb_xor, hw, limb_low _ i hi, foldHigh]
  simp only [reducedWord, limb_xor, limb_low _ i hi, limb_shift _ _ 2 (by decide),
    limb_shift _ _ 5 (by decide), limb_shift _ _ 10 (by decide)]

end QRCS.QMAC
