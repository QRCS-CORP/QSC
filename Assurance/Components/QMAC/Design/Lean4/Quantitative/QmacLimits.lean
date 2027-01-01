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

import QmacTransfer

/-! QSA-LEAN-06. Exact budgets and an integer certificate for a dyadic target.
The natural number w denominates the supplied joint gap in units of 2⁻²⁵⁶.
A budget can be selected only when the premise itself fits. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.QMAC.Quant
open QRCS.QMAC.Auth
open QRCS.Quantitative
noncomputable section

def degree (n : ℕ) := n / 32 + 2

def usage (q v d t b : ℕ) : Usage :=
  ⟨{qmacCost q v d with steps := t, bytes := b}, d, 0⟩

def losses (ε : ℚ) : Factor → ℚ
  | .joint => ε
  | _ => 0

def checkCap (d w k : ℕ) := (2 ^ 256 - w * 2 ^ k) / (d * 2 ^ k)

private theorem no_win {I : Type} {d q v : ℕ} (u : Inputs I) (T : Table I)
    (a : Plan I d) (h : Auth.Budget q v a) (s : History I) :
    v = 0 → ¬ wins u T s a := by
  induction h generalizing s with
  | stop => intro _; rw [wins]; exact id
  | issue _ ih =>
    intro hv
    rw [wins]
    split
    · exact ih _ _ hv
    · exact id
  | check => intro hv; cases hv

theorem no_checks {I C : Type} {d q : ℕ} (D : Derive) (u : Inputs I)
    (a : C → Plan I d) (h : ∀ c, Auth.Budget q 0 (a c)) : real D u a = 0 := by
  have hzero : (fun z : C × Block => firstFresh u (a z.1) (keyed D u z.2)) =
      (fun _ => False) := by
    funext z
    exact propext ⟨no_win u (keyed D u z.2) (a z.1) (h z.1) (fun _ => none) rfl, False.elim⟩
  unfold real prob
  rw [hzero, count_false, Nat.cast_zero, zero_div]

theorem integer_test (v d w k : ℕ) :
    ((w : ℚ) / 2 ^ 256 + (v : ℚ) * d / 2 ^ 256 ≤ 1 / 2 ^ k ↔
      (w + v * d) * 2 ^ k ≤ 2 ^ 256) := by
  have hp : (0 : ℚ) < 2 ^ 256 := pow_pos (by norm_num) _
  have hk : (0 : ℚ) < 2 ^ k := pow_pos (by norm_num) _
  rw [← add_div, div_le_div_iff₀ hp hk, one_mul]
  have hc : (((((w + v * d) * 2 ^ k : ℕ) : ℚ) ≤ ((2 ^ 256 : ℕ) : ℚ)) ↔
      (w + v * d) * 2 ^ k ≤ 2 ^ 256) := Nat.cast_le
  simpa only [Nat.cast_mul, Nat.cast_add, Nat.cast_pow, Nat.cast_ofNat] using hc

theorem cap_iff (v d w k : ℕ) (hd : 0 < d) (hw : w * 2 ^ k ≤ 2 ^ 256) :
    (w + v * d) * 2 ^ k ≤ 2 ^ 256 ↔ v ≤ checkCap d w k := by
  have hp : 0 < d * 2 ^ k := Nat.mul_pos hd (Nat.two_pow_pos _)
  rw [checkCap, Nat.le_div_iff_mul_le hp, Nat.add_mul, Nat.mul_assoc v]
  omega

theorem limits :
    (∀ (n : ℕ) (m : Bytes), n < 2 ^ 64 → m.length ≤ n →
      valid (degree n) m ∧ (frame m).length ≤ degree n) ∧
    (∀ (q v d t b : ℕ) (r : Prices),
      (usage q v d t b).limit.calls = q + v ∧
      (usage q v d t b).limit.blocks = (q + v) * d ∧
      work r (usage q v d t b).limit =
        r.setup + t + (q + v) * r.callCost + (q + v) * d * r.blockCost +
          (q + v) * r.recordCost + b * r.byteCost) ∧
    (∀ {I C : Type} {d q : ℕ} (D : Derive) (u : Inputs I) (a : C → Plan I d),
      (∀ c, Auth.Budget q 0 (a c)) → real D u a = 0) ∧
    (∀ (v d w k : ℕ),
      ((w : ℚ) / 2 ^ 256 + (v : ℚ) * d / 2 ^ 256 ≤ 1 / 2 ^ k ↔
        (w + v * d) * 2 ^ k ≤ 2 ^ 256)) ∧
    (∀ (v d w k : ℕ), 0 < d → w * 2 ^ k ≤ 2 ^ 256 →
      ((w + v * d) * 2 ^ k ≤ 2 ^ 256 ↔ v ≤ checkCap d w k)) := by
  refine ⟨?_, fun _ _ _ _ _ _ => ⟨rfl, rfl, rfl⟩, @no_checks, integer_test, cap_iff⟩
  intro n m hn hm
  have h : m.length / 32 + 2 ≤ degree n := by unfold degree; omega
  exact ⟨⟨lt_of_le_of_lt hm hn, h⟩, by rw [frame_length]; exact h⟩

end
end QRCS.QMAC.Quant
