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

import ScatterTable

/-!
SCB-02. Relate each successful fill to a sequence of logical workspace
copies. Different payloads and separately built tables are allowed.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- The table entries assigned by the two nested loops in one fill. -/
def populated (m : Nat) (table : Nat → Nat) : Prop :=
  ∀ r j : Nat, r < rows m → j < lanes m →
    table (lanes m * r + j) = r + j * rows m

/-- There is a table satisfying every assignment. -/
theorem table_exists (m : Nat) (hm : 0 < m) : populated m (scatter m) :=
  fun r j hr hj => (table_write m r j hm hr hj).2.2

/-- Only entries written by the nested loops are read by the fill. -/
theorem table_read (m i : Nat) (hm : 0 < m) (hi : i < lineCount m)
    (table : Nat → Nat) (h : populated m table) : table i = scatter m i := by
  obtain ⟨r, j, hr, hj, slot, val, _⟩ := table_unique m i hm hi
  exact (congrArg table slot.symm).trans ((h r j hr hj).trans val)

/-- One table per fill. Entries outside the allocated interval are never read. -/
abbrev Tables := Nat → Nat → Nat

/-- The first 64 bytes drawn at a step can vary freely between executions.
The two arguments are the fill number and the position in that fill. -/
abbrev Payloads := Nat → Nat → Fin 64 → Fin 256

/-- A logical copy has a table read, a workspace destination and a payload. -/
structure Copy where
  slot : Nat
  offset : Nat
  data : Fin 64 → Fin 256

/-- Observe the table slot, relative byte offset and byte count. -/
def observe (e : Copy) : Nat × Nat × Nat := (e.slot, e.offset, 64)

/-- The forward loop reads the current entry, multiplies by the line size
and copies the bytes for this step. The outer list retains fill boundaries. -/
def copies (c m : Nat) (tables : Tables) (data : Payloads) : List (List Copy) :=
  (List.range c).map fun pass =>
    (List.range (workspace m / 64)).map fun i =>
      ⟨i, tables pass i * 64, data pass i⟩

/-- Relative addresses and widths only, in execution order. -/
def trace (c m : Nat) (tables : Tables) (data : Payloads) : List (List (Nat × Nat × Nat)) :=
  (copies c m tables data).map (List.map observe)

/-- The canonical schedule depends only on the public iteration and memory costs. -/
def schedule (c m : Nat) : List (List (Nat × Nat × Nat)) :=
  (List.range c).map fun _ =>
    (List.range (lineCount m)).map fun i => (i, 64 * scatter m i, 64)

/-- Every possible full trace reduces to this schedule. -/
theorem trace_schedule (c m : Nat) (hm : 0 < m) (tables : Tables) (data : Payloads)
    (ht : ∀ pass, pass < c → populated m (tables pass)) :
    trace c m tables data = schedule c m := by
  rw [trace, copies, List.map_map, schedule, (lineAccounting m).2]
  apply List.map_congr_left
  intro pass found
  have hp := List.mem_range.mp found
  simp only [Function.comp_apply, List.map_map]
  apply List.map_congr_left
  intro i seen
  have eq := table_read m i hm (List.mem_range.mp seen) _ (ht pass hp)
  simp only [Function.comp_apply, observe, eq, Nat.mul_comm 64]

/-- Two successful traversals with the same public costs have identical
address traces, for arbitrarily different 64-byte values in every copy. -/
theorem same_trace (c m : Nat) (hm : 0 < m) (a b : Tables) (x y : Payloads)
    (ha : ∀ pass, pass < c → populated m (a pass))
    (hb : ∀ pass, pass < c → populated m (b pass)) :
    trace c m a x = trace c m b y :=
  (trace_schedule c m hm a x ha).trans (trace_schedule c m hm b y hb).symm

/-- There are exactly c fills of L copies. Every scheduled copy is in bounds. -/
theorem schedule_shape (c m : Nat) (hm : 0 < m) :
    (schedule c m).length = c ∧
    ∀ pass, pass < c → ∃ events, (schedule c m)[pass]? = some events ∧
      events.length = lineCount m ∧
      ∀ i, i < lineCount m → events[i]? = some (i, 64 * scatter m i, 64) ∧
        64 * scatter m i + 63 < workspace m := by
  constructor
  · rw [schedule, List.length_map, List.length_range]
  · intro pass hp
    rw [schedule, List.getElem?_map, List.getElem?_range hp, Option.map_some]
    refine ⟨_, rfl, ?_, ?_⟩
    · rw [List.length_map, List.length_range]
    · intro i hi
      exact ⟨by rw [List.getElem?_map, List.getElem?_range hi, Option.map_some],
        writeWithinWorkspace m i 63 hm hi (by decide)⟩

end QRCS.SCB.Model
