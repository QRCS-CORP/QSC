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

import SharedPrimitives

/-! QSA-LEAN-05. Index assumptions by profile and experiment.
A list preserves the two derivation charges of fresh authenticated encryption. -/
set_option autoImplicit false
namespace QRCS.Quantitative

inductive Mode where
  | fresh | online
  deriving DecidableEq

/-- Concrete replacement claims. The Boolean indexes the seeded and independent
comparison games respectively. The ideal SCB experiment requires neither. -/
inductive Factor where
  | joint
  | seedGame (p : Seed) (seeded : Bool)
  | derive (p : Cipher)
  | core (p : Cipher)
  | tag (p : Cipher) (mode : Mode)
  deriving DecidableEq

/-- One key or seed per experiment. There is no online AE constructor. -/
inductive Metric where
  | forgery
  | seedIdeal (p : Seed)
  | seedConcrete (p : Seed)
  | privacy (p : Cipher)
  | auth (p : Cipher) (mode : Mode)
  | ae (p : Cipher)

def factors : Metric → List Factor
  | .forgery => [.joint]
  | .seedIdeal _ => []
  | .seedConcrete p => [.seedGame p true, .seedGame p false]
  | .privacy p => [.derive p, .core p]
  | .auth p m => [.derive p, .tag p m]
  | .ae p => [.derive p, .core p, .derive p, .tag p .fresh]

/-- An oracle result interface, with one fixed table per experiment.
Encoded transcripts and complete lists of checkpoint frames have different types. -/
def Interface : Factor → Type
  | .joint => Word 32 → Frame → Word 32 × Word 32
  | .seedGame _ _ => Environment
  | .derive p => Word (material p) × Word (keyBytes p)
  | .core p => BlockInterface p
  | .tag p .fresh => Frame → Word (keyBytes p)
  | .tag p .online => List Frame → Frame → Word (keyBytes p)

/-- Abstract primitive family in one shared public environment.
Inputs to these projections are fixed for the duration of a test. -/
structure Instances where
  publicRows : Environment
  block : (p : Cipher) → CipherFamily p
  kmac : (p : Cipher) → Machine p

def tagOracle (I : Instances) (p : Cipher) (key : Word (keyBytes p)) :
    (m : Mode) → Interface (.tag p m)
  | .fresh => freshTag p (I.kmac p) key
  | .online => onlineTag p (I.kmac p) key

/-- Total costs include repeats. Bytes count encoded bytes including complete
prefix visits and their event charges in retained-state experiments. -/
structure Budget where
  steps : ℕ
  calls : ℕ
  blocks : ℕ
  issues : ℕ
  checks : ℕ
  bytes : ℕ

structure Prices where
  setup : ℕ
  callCost : ℕ
  blockCost : ℕ
  recordCost : ℕ
  byteCost : ℕ

def qmacCost (q v d : ℕ) : Budget := ⟨0, q + v, (q + v) * d, q, v, 0⟩

def Within (a b : Budget) : Prop :=
  a.steps ≤ b.steps ∧ a.calls ≤ b.calls ∧ a.blocks ≤ b.blocks ∧
  a.issues ≤ b.issues ∧ a.checks ≤ b.checks ∧ a.bytes ≤ b.bytes

def work (r : Prices) (w : Budget) : ℕ :=
  r.setup + w.steps + w.calls * r.callCost + w.blocks * r.blockCost +
    (w.issues + w.checks) * r.recordCost + w.bytes * r.byteCost

private theorem monotone_work (r : Prices) (a b : Budget) (h : Within a b) :
    work r a ≤ work r b := by
  obtain ⟨hs, hc, hb, hi, hv, hl⟩ := h
  exact Nat.add_le_add
    (Nat.add_le_add
      (Nat.add_le_add
        (Nat.add_le_add (Nat.add_le_add (Nat.le_refl r.setup) hs) (Nat.mul_le_mul_right _ hc))
        (Nat.mul_le_mul_right _ hb))
      (Nat.mul_le_mul_right _ (Nat.add_le_add hi hv)))
    (Nat.mul_le_mul_right _ hl)

/-- Full issue and verification paths remain charged on every visit. -/
theorem registered :
    (∀ p : Cipher, material p ≤ offset p ∧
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
      work r {w with bytes := w.bytes + n} = work r w + n * r.byteCost) := by
  refine ⟨?_, ?_, fun _ => ⟨rfl, rfl⟩, rfl, monotone_work, fun _ _ _ => ⟨rfl, rfl⟩, ?_⟩
  · intro p
    cases p <;> decide
  · intro p
    refine ⟨rfl, rfl, ?_, ?_, rfl, rfl⟩ <;> simp [factors]
  · intro r w n
    simp only [work, Nat.add_mul, Nat.add_assoc]

end QRCS.Quantitative
