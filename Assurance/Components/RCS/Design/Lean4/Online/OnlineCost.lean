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

import OnlineGame

/-! RCS-06. Simulator overhead for both tests, with full-prefix billing. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Online
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

/-- The byte coefficient also covers a unit for each replayed event. This
includes empty calls and intermediate squeezes. The decision coefficient
adds the cost of a full tag disclosure or comparison at the terminal node. -/
def chunkFee (r : Price) (t : ℕ) (h : History) (n : ℕ) (q : Bool) :=
  t + 1 + charge n * r.block + q.toNat * r.record + bill h n q * r.byte

def Pays {p : Profile} (r : Price) (time : ℕ) : Tree p → Prop
  | .done t _ => t + 1 ≤ time
  | .issue t h q l _ next =>
    let c := chunkFee r t h l.length q
    c ≤ time ∧ ∀ x : Bytes, x.length = l.length → ∀ tag : Tag p,
      Pays r (time - c) (next x (if q then some tag else none))
  | .check t h x _ reject =>
    let c := fee r t 0 (bill h x.length true)
    c ≤ time ∧ Pays r (time - c) reject

private theorem split_cost (x n c : ℕ) (h : n ≤ x) :
    x * c = (x - n) * c + n * c := by
  rw [← Nat.add_mul, Nat.sub_add_cancel h]

theorem pays_all (p : Profile) (d : Rules) (r : Price) (w : Fuel) (s : Book)
    (a : Tree p) (ok : Admitted p d w s a) : Pays r (workLimit r w) a := by
  induction a generalizing w s with
  | done t g =>
    rw [Admitted] at ok
    rw [Pays, workLimit]
    omega
  | issue t h q l _ next ih =>
    rw [Admitted] at ok
    obtain ⟨_, _, _, _, pos, blocks, bytes, tm, tail⟩ := ok
    let cost := chunkFee r t h l.length q
    have exactTime :
        workLimit r w = cost + workLimit r (disclose w t l.length (bill h l.length q) q) := by
      have x := split_cost w.blocks _ r.block blocks
      have y := split_cost w.bytes _ r.byte bytes
      have z := split_cost w.issues _ r.record pos
      simp only [workLimit, disclose, cost, chunkFee, Nat.add_mul]
      omega
    rw [Pays, exactTime]
    exact ⟨Nat.le_add_right _ _, fun ct eq tag => by
      dsimp only [cost]
      rw [Nat.add_sub_cancel_left]
      exact ih ct _ _ _ (tail ct eq tag)⟩
  | check t h ct _ reject ih =>
    rw [Admitted] at ok
    obtain ⟨_, _, _, pos, bytes, tm, tail⟩ := ok
    let cost := fee r t 0 (bill h ct.length true)
    have exactTime : workLimit r w = cost + workLimit r (debit w t (bill h ct.length true)) := by
      have y := split_cost w.bytes _ r.byte bytes
      have z := split_cost w.checks 1 r.record pos
      simp only [workLimit, debit, cost, fee, Nat.add_mul, Nat.one_mul, Nat.zero_mul] at *
      omega
    rw [Pays, exactTime]
    refine ⟨Nat.le_add_right _ _, ?_⟩
    dsimp only [cost]
    rw [Nat.add_sub_cancel_left]
    exact ih _ _ tail

theorem total_budget (p : Profile) (d : Rules) (r : Price) (w : Fuel)
    (a : Tree p) (ok : Admitted p d w initial a) :
    timeLimit r w = r.setup + (w.time + w.blocks * r.block +
      (w.issues + w.checks) * r.record + w.bytes * r.byte) ∧
    Pays r (timeLimit r w - r.setup) a := by
  rw [timeLimit, Nat.add_sub_cancel_left]
  exact ⟨rfl,pays_all _ _ _ _ _ _ ok⟩

end
end QRCS.RCS.Online
