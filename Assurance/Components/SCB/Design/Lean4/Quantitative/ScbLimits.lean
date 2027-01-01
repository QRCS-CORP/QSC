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

import ScbProbability

/-! QSA-LEAN-07. Account for observer and private work separately.
Use an integer test for the uncapped rational bound at a dyadic threshold. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.SCB.Quant
open QRCS.SCB.Ideal
open QRCS.Quantitative (Environment Seed seedBytes Usage Budget Prices work Factor
  seedLoss total ceiling)
noncomputable section

/-- Named initialization, one fill and digest per pass and final expansion.
The independent-output experiment has no private primitive requests. -/
def privateCalls (d : Config) (g : Bool) := if g then 2 * d.cpu + 2 else 0

/-- Extra steps and bytes include all remaining simulator work for this
game. The caller must cover the workspace, transcripts and challenge. -/
def budget (d : Config) (g : Bool) (s b : ℕ) : Budget :=
  ⟨s, d.q + privateCalls d g, 0, 0, 0, d.budget + b⟩

def fits (d : Config) (w k : ℕ) :=
  (w + pairs (d.cpu + 2)) * 2 ^ k ≤ population d.p

def queryCap (d : Config) (w k : ℕ) : ℕ :=
  (population d.p - (w + pairs (d.cpu + 2)) * 2 ^ k) / ((d.cpu + 2) * 2 ^ k)

theorem integerTest (d : Config) (w k : ℕ) :
    ((w : ℚ) / population d.p + seedLoss (usage d) (profile d.p) ≤ 1 / 2 ^ k ↔
      (w + loss d) * 2 ^ k ≤ population d.p) := by
  have hp : 0 < population d.p := by rw [population_bits]; exact Nat.two_pow_pos _
  have hk : (0 : ℚ) < 2 ^ k := pow_pos (by norm_num) _
  rw [loss_eq, ← add_div, div_le_div_iff₀ (Nat.cast_pos.mpr hp) hk, one_mul]
  have hc : (((((w + loss d) * 2 ^ k : ℕ) : ℚ) ≤ (population d.p : ℚ)) ↔
      (w + loss d) * 2 ^ k ≤ population d.p) := Nat.cast_le
  simpa only [Nat.cast_mul, Nat.cast_add, Nat.cast_pow, Nat.cast_ofNat] using hc

theorem limitTest (d : Config) (w k : ℕ) :
    ((w + loss d) * 2 ^ k ≤ population d.p ↔ fits d w k ∧ d.q ≤ queryCap d w k) := by
  have pos : 0 < (d.cpu + 2) * 2 ^ k := Nat.mul_pos (by omega) (Nat.two_pow_pos _)
  have eq : (w + loss d) * 2 ^ k =
      (w + pairs (d.cpu + 2)) * 2 ^ k + d.q * ((d.cpu + 2) * 2 ^ k) := by
    rw [loss, Nat.add_comm ((d.cpu + 2) * d.q), ← Nat.add_assoc,
      Nat.add_mul, Nat.mul_comm (d.cpu + 2) d.q, Nat.mul_assoc d.q]
  rw [eq, fits, queryCap, Nat.le_div_iff_mul_le pos]
  omega

theorem limits :
    (∀ (d : Config) (E : Environment) (a : Strategy) (x : Bytes)
      (g : Bool) (s b : ℕ),
      (observe E d a x).trace.length + privateCalls d g ≤ (budget d g s b).calls ∧
      ((observe E d a x).trace.map cost).sum + b ≤ (budget d g s b).bytes) ∧
    (∀ (d : Config) (s b : ℕ), (budget d true s b).calls = d.q + 2 * d.cpu + 2 ∧
      (budget d false s b).calls = d.q ∧ (usage d).limit.calls = d.q) ∧
    (∀ (d : Config) (w k : ℕ),
      ((w : ℚ) / population d.p + seedLoss (usage d) (profile d.p) ≤ 1 / 2 ^ k ↔
        (w + loss d) * 2 ^ k ≤ population d.p)) ∧
    (∀ (d : Config) (w k : ℕ),
      ((w + loss d) * 2 ^ k ≤ population d.p ↔
        fits d w k ∧ d.q ≤ queryCap d w k)) := by
  refine ⟨?_, ?_, integerTest, limitTest⟩
  · intro d E a x g s b
    have h := interfaces.2.2.2.2.2.2 E d a x
    exact ⟨Nat.add_le_add_right h.1 _, Nat.add_le_add_right h.2 _⟩
  · intro d s b
    simp [budget, privateCalls, usage, Nat.add_assoc]

end
end QRCS.SCB.Quant
