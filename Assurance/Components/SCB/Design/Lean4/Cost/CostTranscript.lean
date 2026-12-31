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

import CostBase
import ScatterSchedule

/-!
SCB-03. Record the two ordered index fields after each copy and the size of
the following workspace update, if present. Counts are logical input bytes.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- Eight octets in order of increasing significance, as in qsc_intutils_le64to8. -/
def indexLE64 (v : Nat) : List (Fin 256) :=
  (List.range 8).map fun j => ⟨(v / 2^(8 * j)) % 256, Nat.mod_lt _ (by decide)⟩

/-- Field size and the individual little-endian digits. -/
theorem index_octets (v : Nat) :
    (indexLE64 v).length = 8 ∧
    ∀ j : Nat, j < 8 → (indexLE64 v)[j]?.map Fin.val = some ((v / 2^(8 * j)) % 256) := by
  refine ⟨by rw [indexLE64, List.length_map, List.length_range], ?_⟩
  intro j hj
  rw [indexLE64, List.getElem?_map, List.getElem?_range hj]
  rfl

/-- The two fields are sent in this order. The workspace length is zero
when the loop does not perform a full-buffer update at this step. -/
structure LineInput where
  position : List (Fin 256)
  destinationLine : List (Fin 256)
  bufferBytes : Nat

/-- The branch uses the number of completed lines, including the current one. -/
def lineInput (m : Nat) (table : Nat → Nat) (i : Nat) : LineInput :=
  ⟨indexLE64 i, indexLE64 (table i),
    if (i + 1) % ((256 * 1024) / 64) = 0 then workspace m else 0⟩

/-- Model the input contributed by a prefix of n line copies. -/
def fillInputs (m : Nat) (table : Nat → Nat) (n : Nat) : List LineInput :=
  (List.range n).map (lineInput m table)

/-- Each successful fill starts at line zero and uses its own table. -/
def generationInputs (m c : Nat) (tables : Tables) : List (List LineInput) :=
  (List.range c).map fun pass => fillInputs m (tables pass) (workspace m / 64)

/-- Project just the two index fields of each line, excluding the workspace. -/
def indexBytes (xs : List LineInput) : Nat :=
  (xs.flatMap fun x => x.position ++ x.destinationLine).length

/-- Sum just the calls whose source is the full workspace. -/
def bufferBytes (xs : List LineInput) : Nat :=
  (xs.map LineInput.bufferBytes).sum

/-- Each prefix contributes two eight-byte fields per completed line. -/
theorem prefix_indices (m : Nat) (table : Nat → Nat) (n : Nat) :
    indexBytes (fillInputs m table n) = n * (8 + 8) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    have step : fillInputs m table (n+1) =
        fillInputs m table n ++ [lineInput m table n] := by
      rw [fillInputs, fillInputs, List.range_succ, List.map_append, List.map_singleton]
    rw [step, Nat.succ_mul, ← ih]
    simp only [indexBytes, List.flatMap_append, List.flatMap_cons, List.flatMap_nil,
      List.append_nil, List.length_append, lineInput, (index_octets _).1]

/-- A triggering line adds the full length, including on the last line. -/
theorem prefix_buffer (m : Nat) (table : Nat → Nat) (n : Nat) :
    bufferBytes (fillInputs m table n) = absorptions n * workspace m := by
  induction n with
  | zero => exact (Nat.zero_mul _).symm
  | succ n ih =>
    have step : fillInputs m table (n+1) =
        fillInputs m table n ++ [lineInput m table n] := by
      rw [fillInputs, fillInputs, List.range_succ, List.map_append, List.map_singleton]
    rw [step, absorptions, Nat.add_mul, ← ih]
    simp only [bufferBytes, List.map_append, List.map_singleton, List.sum_append,
      List.sum_cons, List.sum_nil, Nat.add_zero, lineInput]
    change _ + (if (n + 1) % 4096 = 0 then workspace m else 0) = _
    split <;> simp_all only [Nat.one_mul, Nat.zero_mul]

/-- Count the bytes up to any point of an actual pass, including both endpoints. -/
theorem prefix_amounts (m : Nat) (table : Nat → Nat) (n : Nat) (hn : n ≤ lineCount m) :
    let part := (fillInputs m table (lineCount m)).take n
    indexBytes part = 16 * n ∧ bufferBytes part = (n / 4096) * workspace m := by
  have eq : (fillInputs m table (lineCount m)).take n = fillInputs m table n := by
    rw [fillInputs, ← List.map_take, List.take_range, Nat.min_eq_left hn, fillInputs]
  dsimp only
  rw [eq, prefix_indices, prefix_buffer, countedAbsorptions, Nat.mul_comm n]
  exact ⟨rfl, rfl⟩

/-- Both input integers are representable before encoding on either host width. -/
theorem fields_fit (m i : Nat) (hm : 0 < m) (bound : m ≤ 128) (hi : i < lineCount m) :
    i < 2^64 ∧ scatter m i < 2^64 := by
  have dest := ((scatterInverseLaws m hm).1 i hi).1
  unfold lineCount at hi dest
  omega

end QRCS.SCB.Model
