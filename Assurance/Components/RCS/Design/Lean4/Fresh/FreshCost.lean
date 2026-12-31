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

import FreshGame

/-! RCS-05. A parametric time charge for the three distinguishing reductions. -/
set_option autoImplicit false
namespace QRCS.RCS.Fresh
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter
noncomputable section

/-- External local costs in one common unit. Setup covers the joint draw
and the fixed public customization. Per-record work includes the fixed
schedule, history lookup, key initialization, squeeze and tag handling. -/
structure Price where
  setup : ℕ
  block : ℕ
  record : ℕ
  byte : ℕ

def workLimit (r : Price) (w : Fuel) :=
  w.time + w.blocks * r.block + (w.issues + w.checks) * r.record + w.bytes * r.byte

def timeLimit (r : Price) (w : Fuel) := r.setup + workLimit r w

def fee (r : Price) (work blocks bytes : ℕ) :=
  (work + 1) + blocks * r.block + r.record + bytes * r.byte

/-- A privacy simulator forces rejection. The integrity simulator stops
at its first accepted guess. Neither decrypts a successful guess. -/
def Affordable {p : Profile} (r : Price) (time : ℕ) : Plan p → Prop
  | .done t _ => t + 1 ≤ time
  | .issue t h l _ next =>
    let cost := fee r t (charge l.length) (volume h l.length)
    cost ≤ time ∧ ∀ ct : Bytes, ct.length = l.length → ∀ tag,
      Affordable r (time - cost) (next ct tag)
  | .check t h ct _ next =>
    let cost := fee r t 0 (volume h ct.length)
    cost ≤ time ∧ Affordable r (time - cost) (next none)

private theorem remaining (x n c : ℕ) (h : n ≤ x) :
    x * c = (x - n) * c + n * c := by
  rw [← Nat.add_mul, Nat.sub_add_cancel h]

theorem cost_bound (p : Profile) (d : Domain) (r : Price) (w : Fuel) (s : Ledger)
    (a : Plan p) (ok : Safe p d w s a) : Affordable r (workLimit r w) a := by
  induction a generalizing w s with
  | done t g =>
    rw [Safe] at ok
    rw [Affordable, workLimit]
    omega
  | issue t h l _ next ih =>
    rw [Safe] at ok
    obtain ⟨_, _, _, pos, blocks, bytes, tm, tail⟩ := ok
    let cost := fee r t (charge l.length) (volume h l.length)
    have exactTime :
        workLimit r w = cost + workLimit r (spend w t l.length (volume h l.length)) := by
      have x := remaining w.blocks _ r.block blocks
      have y := remaining w.bytes _ r.byte bytes
      have z := remaining w.issues 1 r.record pos
      simp only [workLimit, spend, cost, fee, Nat.add_mul, Nat.one_mul] at *
      omega
    rw [Affordable, exactTime]
    exact ⟨Nat.le_add_right _ _, fun ct eq tag => by
      dsimp only [cost]
      rw [Nat.add_sub_cancel_left]
      exact ih ct tag _ _ (tail ct eq tag)⟩
  | check t h ct _ next ih =>
    rw [Safe] at ok
    obtain ⟨_, pos, bytes, tm, tail⟩ := ok
    let cost := fee r t 0 (volume h ct.length)
    have exactTime : workLimit r w = cost + workLimit r (debit w t (volume h ct.length)) := by
      have y := remaining w.bytes _ r.byte bytes
      have z := remaining w.checks 1 r.record pos
      simp only [workLimit, debit, cost, fee, Nat.add_mul, Nat.one_mul, Nat.zero_mul] at *
      omega
    rw [Affordable, exactTime]
    refine ⟨Nat.le_add_right _ _, ?_⟩
    dsimp only [cost]
    rw [Nat.add_sub_cancel_left]
    exact ih none _ _ (tail none)

end
end QRCS.RCS.Fresh
