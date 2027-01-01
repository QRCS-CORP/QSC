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

import ScopeWitnesses

/-! Check each fully quantified target independently of the implementation file. -/
set_option autoImplicit false
set_option exponentiation.threshold 1024
open QRCS.Quantitative

example : (∀ (E : Environment) (a : Address) (m n : ℕ) (h : m ≤ n) (i : Fin m),
      takeRow E a m i = takeRow E a n (Fin.castLE h i)) ∧
    (∀ (p : Cipher) (E : Environment) (k : Word (keyBytes p)) (name : Name p)
      (i : Fin (material p)) (j : Fin (keyBytes p)),
      i.val < offset p + j.val ∧
      (splitKeys E p k name).1 i = E (.derive p k name) i.val ∧
      (splitKeys E p k name).2 j = E (.derive p k name) (offset p + j.val)) ∧
    (∀ (E : Environment) (k n : Word 32) (info : List UInt8) (i j : Fin 32),
      i.val < 32 + j.val ∧ (qmacPair E k n info).1 i = E (.joint k n info) i.val ∧
      (qmacPair E k n info).2 j = E (.joint k n info) (32 + j.val)) ∧
    (∀ (p : Cipher) (M : Machine p) (s : M.State) (xs ys : List Frame),
      resume p M s (xs ++ ys) = resume p M (resume p M s xs) ys) ∧
    (∀ (p : Cipher) (M : Machine p) (s : M.State) (xs : List Frame) (x : Frame),
      resume p M s (xs ++ [x]) = (M.finish (resume p M s xs) x).2) ∧
    (∀ (p : Seed) (data : List UInt8) (E : Environment) (i : Fin (seedBytes p)),
      digest E p data i = E (.sha3 p data) i.val) := QRCS.Quantitative.primitiveSpec

#print axioms QRCS.Quantitative.primitiveSpec

example : (∀ p : Cipher, material p ≤ offset p ∧
      (keyBytes p = 32 ∨ keyBytes p = 64)) ∧
    (∀ p : Cipher,
      factors (.auth p .fresh) = [.derive p, .tag p .fresh] ∧
      factors (.auth p .online) = [.derive p, .tag p .online] ∧
      Factor.tag p .fresh ∉ factors (.auth p .online) ∧
      Factor.tag p .online ∉ factors (.auth p .fresh) ∧
      factors (.ae p) = factors (.privacy p) ++ factors (.auth p .fresh) ∧
      factors (.ae p) = [.derive p, .core p, .derive p, .tag p .fresh]) ∧
    (∀ p : Seed, factors (.seedIdeal p) = [] ∧
      factors (.seedConcrete p) = [.seedGame p true, .seedGame p false]) ∧
    factors .forgery = [.joint] ∧
    (∀ (r : Prices) (a b : Budget), Within a b → work r a ≤ work r b) ∧
    (∀ (q v d : ℕ), (qmacCost q v d).calls = q + v ∧
      (qmacCost q v d).blocks = (q + v) * d) ∧
    (∀ (r : Prices) (w : Budget) (n : ℕ),
      work r {w with bytes := w.bytes + n} = work r w + n * r.byteCost) := QRCS.Quantitative.registered

#print axioms QRCS.Quantitative.registered

example : (∀ (B : Bank) (w : Budget) (e : Factor → ℚ) (fs : List Factor) (x y : ℚ),
      Bounded B w e → Path B w fs x y → |x - y| ≤ charge e fs) ∧
    (∀ (B : Bank) (u : Usage) (e : Factor → ℚ) (m : Metric) (x y z : ℚ),
      Bounded B u.limit e → Path B u.limit (factors m) x y →
      |y - z| ≤ remainder u m → |x - z| ≤ cap m →
      |x - z| ≤ ceiling u e m) ∧
    (∀ (u : Usage) (e : Factor → ℚ) (p : Seed) (x y a b : ℚ),
      |x - a| ≤ e (.seedGame p true) → |y - b| ≤ e (.seedGame p false) →
      |a - b| ≤ seedLoss u p → |x - y| ≤ 1 →
      |x - y| ≤ ceiling u e (.seedConcrete p)) ∧
    (∀ (u : Usage) (e : Factor → ℚ) (p : Cipher) (x y z : ℚ),
      x ≤ ceiling u e (.privacy p) → y ≤ ceiling u e (.auth p .fresh) →
      z ≤ x + y → z ≤ 1 / 2 → z ≤ ceiling u e (.ae p)) ∧
    (∀ (u : Usage) (e : Factor → ℚ) (p : Cipher),
      total u e (.ae p) = total u e (.privacy p) + total u e (.auth p .fresh)) ∧
    (∀ (u : Usage) (e : Factor → ℚ) (m : Metric) (x : ℚ) (k : ℕ),
      x ≤ ceiling u e m → total u e m * 2 ^ k ≤ 1 → x ≤ 1 / 2 ^ k) ∧
    (∀ (u : Usage) (e : Factor → ℚ),
      total u e .forgery = e .joint + (u.limit.checks : ℚ) * u.degree / 2 ^ 256) ∧
    (∀ (u : Usage) (e : Factor → ℚ) (p : Cipher) (m : Mode),
      total u e (.auth p m) =
        e (.derive p) + e (.tag p m) + (u.limit.checks : ℚ) / 2 ^ (8 * keyBytes p)) ∧
    (∀ (u : Usage) (e : Factor → ℚ) (p : Cipher),
      total u e (.privacy p) = e (.derive p) + e (.core p) + switching p u.limit.blocks) := QRCS.Quantitative.quantitative

#print axioms QRCS.Quantitative.quantitative

example : (∀ (I : Instances) (_v : (f : Factor) → Interface f),
      ∃ B : Bank, B.instanceData = I ∧ Bounded B sampleBudget (fun _ => 1 / 8) ∧
        Path B sampleBudget [.joint] 1 1) ∧
    (∀ (p : Cipher),
      factors (.auth p .online) ≠ factors (.auth p .fresh) ∧
      (8 * keyBytes p = 256 ∨ 8 * keyBytes p = 512)) ∧
    (∀ (p : Seed), (seedBytes p, rate p) = (32, 136) ∨
      (seedBytes p, rate p) = (64, 72)) ∧
    (∀ u : Usage, u.limit.checks = 0 →
      total u (fun _ => 1 / 8) .forgery = 1 / 8) ∧
    (∀ (u : Usage) (p : Seed), u.passes = 1 → u.limit.calls = 1 →
      seedLoss u p = 6 / 2 ^ (8 * seedBytes p)) ∧
    (∀ x : ℚ, x ≤ 1 / 8 + 1 / 16 + 1 / 16 → x ≤ 1 / 2 ^ (2 : ℕ)) := QRCS.Quantitative.witnesses

#print axioms QRCS.Quantitative.witnesses
