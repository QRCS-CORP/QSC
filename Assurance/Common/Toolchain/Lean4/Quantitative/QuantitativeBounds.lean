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

import AssumptionRegister
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum

/-! QSA-LEAN-05. Exact rational accounting for covered replacement tests.
All numerical gaps remain theorem parameters. Each application must supply
the actual reductions, model correspondence, range and resource evidence. -/
set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.Quantitative
noncomputable section

/-- Each label denotes a whole experiment, including its strategy and coins.
The same instance and cost schedule apply along the entire comparison. -/
structure Bank where
  instanceData : Instances
  price : Prices
  Test : Factor → Type
  evaluate : (f : Factor) → Test f → Interface f → Prop
  realMean : Instances → (f : Factor) → (Interface f → Prop) → ℚ
  idealMean : Instances → (f : Factor) → (Interface f → Prop) → ℚ
  rangeReal : ∀ f t, 0 ≤ realMean instanceData f t ∧ realMean instanceData f t ≤ 1
  rangeIdeal : ∀ f t, 0 ≤ idealMean instanceData f t ∧ idealMean instanceData f t ≤ 1
  usage : (f : Factor) → Test f → Budget
  allowed : (f : Factor) → ℕ → Test f → Prop

def Bank.real (B : Bank) (f : Factor) (t : B.Test f) : ℚ :=
  B.realMean B.instanceData f (B.evaluate f t)

def Bank.ideal (B : Bank) (f : Factor) (t : B.Test f) : ℚ :=
  B.idealMean B.instanceData f (B.evaluate f t)

/-- Primitive hypotheses quantify only over eligible tests. -/
def Bounded (B : Bank) (w : Budget) (e : Factor → ℚ) : Prop :=
  ∀ f t, Within (B.usage f t) w → B.allowed f (work B.price w) t →
    |B.real f t - B.ideal f t| ≤ e f

/-- The comparison must actually link the endpoints in the declared order.
Both resource coverage and test eligibility are explicit at every step. -/
inductive Path (B : Bank) (w : Budget) : List Factor → ℚ → ℚ → Prop where
  | done (x : ℚ) : Path B w [] x x
  | step {f : Factor} {fs : List Factor} {z : ℚ} (t : B.Test f)
      (paid : Within (B.usage f t) w) (covered : B.allowed f (work B.price w) t)
      (tail : Path B w fs (B.ideal f t) z) : Path B w (f :: fs) (B.real f t) z

def charge (e : Factor → ℚ) : List Factor → ℚ
  | [] => 0
  | f :: fs => e f + charge e fs

private theorem triangle (x y z : ℚ) : |x - z| ≤ |x - y| + |y - z| := by
  have h := abs_le.mp (le_refl |x - y|)
  have g := abs_le.mp (le_refl |y - z|)
  apply abs_le.mpr
  constructor <;> linarith [h.1, h.2, g.1, g.2]

private theorem path_bound (B : Bank) (w : Budget) (e : Factor → ℚ) (fs : List Factor)
    (x y : ℚ) (hyp : Bounded B w e) (h : Path B w fs x y) :
    |x - y| ≤ charge e fs := by
  induction h with
  | done x => simp [charge]
  | @step f fs z t paid covered tail ih =>
    exact le_trans (triangle _ (B.ideal f t) _)
      (add_le_add (hyp f t paid covered) ih)

structure Usage where
  limit : Budget
  degree : ℕ
  passes : ℕ

/-- Prior ideal count normalized by the profile's seed space. -/
def seedLoss (u : Usage) (p : Seed) : ℚ :=
  let k := u.passes + 2
  ((k * u.limit.calls + k * (k - 1) / 2 : ℕ) : ℚ) / 2 ^ (8 * seedBytes p)

def switching (p : Cipher) (n : ℕ) : ℚ :=
  match p with
  | .c20 | .c40 => 0
  | _ => (n : ℚ) * ((n - 1 : ℕ) : ℚ) / 2 ^ 257

def remainder (u : Usage) : Metric → ℚ
  | .forgery => (u.limit.checks : ℚ) * u.degree / 2 ^ 256
  | .seedIdeal p | .seedConcrete p => seedLoss u p
  | .privacy p => switching p u.limit.blocks
  | .auth p _ => (u.limit.checks : ℚ) / 2 ^ (8 * keyBytes p)
  | .ae p => switching p u.limit.blocks + (u.limit.checks : ℚ) / 2 ^ (8 * keyBytes p)

def cap : Metric → ℚ
  | .privacy _ | .ae _ => 1 / 2
  | _ => 1

def total (u : Usage) (e : Factor → ℚ) (m : Metric) : ℚ :=
  charge e (factors m) + remainder u m

def ceiling (u : Usage) (e : Factor → ℚ) (m : Metric) : ℚ :=
  min (cap m) (total u e m)

private theorem combine (u : Usage) (e : Factor → ℚ) (p : Cipher) :
    total u e (.ae p) = total u e (.privacy p) + total u e (.auth p .fresh) := by
  simp only [total, factors, charge, remainder, add_zero]
  linarith

/-- The second comparison game can change as well as the first. -/
private theorem bridge (u : Usage) (e : Factor → ℚ) (p : Seed) (x y a b : ℚ)
    (hx : |x - a| ≤ e (.seedGame p true)) (hy : |y - b| ≤ e (.seedGame p false))
    (hab : |a - b| ≤ seedLoss u p) (hr : |x - y| ≤ 1) :
    |x - y| ≤ ceiling u e (.seedConcrete p) := by
  refine le_min hr ?_
  simp only [total, factors, charge, remainder, add_zero]
  have h := abs_le.mp hx
  have g := abs_le.mp hy
  have j := abs_le.mp hab
  apply abs_le.mpr
  constructor <;> linarith [h.1, h.2, g.1, g.2, j.1, j.2]

/-- Explicit caps, two-sided idealization, composition and dyadic targets.
The final comparison is an advantage threshold for a fixed budget. -/
theorem quantitative :
    (∀ (B : Bank) (w : Budget) (e : Factor → ℚ) (fs : List Factor) (x y : ℚ),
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
      total u e (.privacy p) = e (.derive p) + e (.core p) + switching p u.limit.blocks) := by
  refine ⟨path_bound, ?_, bridge, ?_, combine, ?_, ?_, ?_, ?_⟩
  · intro B u e m x y z hyp path h r
    exact le_min r (le_trans (triangle x y z)
      (add_le_add (path_bound B u.limit e (factors m) x y hyp path) h))
  · intro u e p x y z hx hy hz hr
    refine le_min hr ?_
    rw [combine]
    exact le_trans hz (add_le_add (le_trans hx (min_le_right _ _))
      (le_trans hy (min_le_right _ _)))
  · intro u e m x k hx ht
    have hp : (0 : ℚ) < 2 ^ k := pow_pos (by norm_num) _
    exact le_trans (le_trans hx (min_le_right _ _)) ((le_div_iff₀ hp).mpr ht)
  · intro u e
    simp only [total, factors, charge, remainder, add_zero]
  · intro u e p m
    simp only [total, factors, charge, remainder, add_zero]
  · intro u e p
    simp only [total, factors, charge, remainder, add_zero]

end
end QRCS.Quantitative
