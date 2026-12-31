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

import ScatterBase

/-!
SCB-02. Relate the two loop indices of scb_scatter_index_dynamic to each
slot later read by scb_fill_memory. All sizes are byte counts or line counts.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- Count 256 KiB lanes using the source's count of complete 64-byte lines. -/
def rawLanes (m : Nat) : Nat := ((workspace m / 64) * 64) / (1024 * 256)

/-- The C helper substitutes one lane if integer division gives zero. -/
def lanes (m : Nat) : Nat := if rawLanes m = 0 then 1 else rawLanes m

/-- The outer loop visits one row at a time within each lane. -/
def rows (m : Nat) : Nat := (workspace m / 64) / lanes m

/-- A positive whole number of MiB always bypasses the fallback. -/
theorem table_dimensions (m : Nat) (hm : 0 < m) :
    workspace m / 64 = lineCount m ∧ rawLanes m = 4 * m ∧
    0 < rawLanes m ∧ lanes m = 4 * m ∧ rows m = 4096 := by
  have raw : rawLanes m = 4 * m := by
    unfold rawLanes workspace
    omega
  have pos : 0 < rawLanes m := by omega
  have width : lanes m = 4 * m := by
    rw [lanes, ite_eq_right (Nat.ne_of_gt pos), raw]
  refine ⟨(lineAccounting m).2, raw, pos, width, ?_⟩
  rw [rows, width, (lineAccounting m).2, lineCount]
  exact Nat.mul_div_cancel _ (by omega)

/-- Recover the nested-loop coordinates from the slot they write. -/
private theorem slot_parts (k r j : Nat) (hj : j < k) :
    (k * r + j) / k = r ∧ (k * r + j) % k = j := by
  have hk : 0 < k := by omega
  rw [Nat.add_comm, Nat.add_mul_div_left _ _ hk, Nat.div_eq_of_lt hj,
    Nat.zero_add, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hj]
  exact ⟨rfl, rfl⟩

/-- Every assignment targets a valid slot, stores a valid line number
and implements the linear scatter map at that slot. -/
theorem table_write (m r j : Nat) (hm : 0 < m) (hr : r < rows m) (hj : j < lanes m) :
    lanes m * r + j < lineCount m ∧ r + j * rows m < lineCount m ∧
    scatter m (lanes m * r + j) = r + j * rows m := by
  obtain ⟨_, _, _, hk, hrows⟩ := table_dimensions m hm
  have size : lanes m * rows m = lineCount m := by
    rw [hk, hrows, Nat.mul_comm, lineCount]
  have slot : lanes m * r + j < lineCount m := calc
    _ < lanes m * r + lanes m := Nat.add_lt_add_left hj _
    _ = lanes m * (r + 1) := (Nat.mul_succ _ _).symm
    _ ≤ lanes m * rows m := Nat.mul_le_mul_left _ hr
    _ = _ := size
  obtain ⟨hq, hrem⟩ := slot_parts (lanes m) r j hj
  have value : scatter m (lanes m * r + j) = r + j * rows m := by
    rw [scatter, transposeIndex, ← hk, ← hrows, hq, hrem, Nat.mul_comm]
  refine ⟨slot, ?_, value⟩
  rw [← value]
  exact ((scatterInverseLaws m hm).1 _ slot).1

/-- Every slot has exactly one writer and the value read by the fill
loop equals the specified scatter destination. -/
theorem table_unique (m i : Nat) (hm : 0 < m) (hi : i < lineCount m) :
    ∃ r j : Nat, r < rows m ∧ j < lanes m ∧ lanes m * r + j = i ∧
      r + j * rows m = scatter m i ∧
      (∀ a b : Nat, a < rows m → b < lanes m → lanes m * a + b = i → a = r ∧ b = j) := by
  obtain ⟨_, _, _, hk, hrows⟩ := table_dimensions m hm
  have pos : 0 < lanes m := by omega
  have hr : i / lanes m < rows m := by
    apply (Nat.div_lt_iff_lt_mul pos).mpr
    rw [hk, hrows]
    exact hi
  have hj := Nat.mod_lt i pos
  have write := Nat.div_add_mod i (lanes m)
  refine ⟨_, _, hr, hj, write, ?_, ?_⟩
  · have value := (table_write m _ _ hm hr hj).2.2
    rw [write] at value
    exact value.symm
  · intro a b _ hb hab
    obtain ⟨hq, hrem⟩ := slot_parts _ a b hb
    rw [hab] at hq hrem
    exact ⟨hq.symm, hrem.symm⟩

end QRCS.SCB.Model
