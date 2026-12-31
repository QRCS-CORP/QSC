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

import Octet
import ScatterBytes

/-!
SCB-04. Model the byte workspace across part or all of a scatter fill.
The input buffer may already contain the preceding pass's output.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- The workspace immediately after generation clears it. -/
def zeroWorkspace (m : Nat) : Bytes := List.replicate (workspace m) 0

/-- The initial workspace has exactly the requested number of bytes. -/
theorem zero_length (m : Nat) : (zeroWorkspace m).length = workspace m :=
  List.length_replicate

/-- The 64 consecutive bytes at the specified destination line. -/
def lineSlice (buf : Bytes) (line : Nat) : Bytes :=
  (buf.drop (64 * line)).take 64

/-- Replace a line with a 64-byte payload, retaining the surrounding bytes. -/
def writeLine (buf : Bytes) (line : Nat) (block : Bytes) : Bytes :=
  buf.take (64 * line) ++ block ++ buf.drop (64 * line + 64)

/-- Apply the first n copies in scatter order to the incoming workspace. -/
def afterLines (m : Nat) (buf : Bytes) (blocks : Nat → Bytes) : Nat → Bytes
  | 0 => buf
  | i + 1 => writeLine (afterLines m buf blocks i) (scatter m i) (blocks i)

/-- Replacing a complete line preserves the workspace length. -/
private theorem write_length (buf block : Bytes) (line : Nat)
    (inside : 64 * line + 64 ≤ buf.length) (size : block.length = 64) :
    (writeLine buf line block).length = buf.length := by
  rw [writeLine, List.length_append, List.length_append, List.length_take,
    List.length_drop, size]
  omega

/-- A read of the just-written line returns the supplied payload. -/
private theorem read_written (buf block : Bytes) (line : Nat)
    (inside : 64 * line + 64 ≤ buf.length) (size : block.length = 64) :
    lineSlice (writeLine buf line block) line = block := by
  have start : (buf.take (64 * line)).length = 64 * line := by
    rw [List.length_take, Nat.min_eq_left (by omega)]
  rw [lineSlice, writeLine, List.append_assoc, List.drop_left' start, List.take_left' size]

/-- A read entirely before or after this write returns its previous contents. -/
private theorem read_disjoint (buf block : Bytes) (line other : Nat)
    (inside : 64 * line + 64 ≤ buf.length) (size : block.length = 64)
    (sep : 64 * other + 64 ≤ 64 * line ∨ 64 * line + 64 ≤ 64 * other) :
    lineSlice (writeLine buf line block) other = lineSlice buf other := by
  have start : (buf.take (64 * line)).length = 64 * line := by
    rw [List.length_take, Nat.min_eq_left (by omega)]
  unfold lineSlice writeLine
  rcases sep with before | after
  · have h : 64 * other + 64 ≤ (buf.take (64 * line)).length := by omega
    rw [List.append_assoc, List.take_drop, List.take_append_of_le_length h,
      List.take_take, Nat.min_eq_left before, ← List.take_drop]
  · have stop : (buf.take (64 * line) ++ block).length = 64 * line + 64 := by
      rw [List.length_append, start, size]
    have h : (buf.take (64 * line) ++ block).length ≤ 64 * other := by omega
    rw [List.drop_append, List.drop_of_length_le h, List.nil_append,
      List.drop_drop, stop, Nat.add_sub_of_le after]

/-- Each visited destination holds its new block. Every unvisited destination
still holds the incoming bytes, including across pass boundaries. -/
theorem after_lines_spec (m : Nat) (buf : Bytes) (blocks : Nat → Bytes) (n : Nat)
    (hm : 0 < m) (hbuf : buf.length = workspace m) (hb : ∀ i, (blocks i).length = 64)
    (hn : n ≤ lineCount m) :
    (afterLines m buf blocks n).length = workspace m ∧
    ∀ i : Nat, i < lineCount m →
      lineSlice (afterLines m buf blocks n) (scatter m i) =
        (if i < n then blocks i else lineSlice buf (scatter m i)) := by
  induction n with
  | zero =>
    refine ⟨hbuf, ?_⟩
    intro i _
    rw [afterLines, ite_eq_right (Nat.not_lt_zero _)]
  | succ n ih =>
    obtain ⟨len, prev⟩ := ih (Nat.le_of_succ_le hn)
    have inside : 64 * scatter m n + 64 ≤ (afterLines m buf blocks n).length := by
      rw [len]
      exact write_interval m n hm hn
    rw [afterLines]
    refine ⟨(write_length _ _ _ inside (hb n)).trans len, ?_⟩
    intro i hi
    by_cases same : i = n
    · subst i
      rw [read_written _ _ _ inside (hb n), ite_eq_left (Nat.lt_succ_self _)]
    · have sep := writes_disjoint m i n hm hi hn same
      rw [read_disjoint _ _ _ _ inside (hb n) sep, prev i hi]
      have seen : i < n + 1 ↔ i < n := by omega
      simp only [seen]

end QRCS.SCB.Model
