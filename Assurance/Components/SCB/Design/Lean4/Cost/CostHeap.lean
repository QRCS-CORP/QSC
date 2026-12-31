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
SCB-03. Track the two explicit heap allocations along a successful generation.
All counts are in bytes. The index width w is sizeof(size_t).
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- Current and maximum simultaneous live bytes for the two SCB buffers. -/
structure HeapUsage where
  live : Nat
  peak : Nat

/-- A successful allocation adds bytes and can raise the peak. -/
def HeapUsage.allocate (h : HeapUsage) (n : Nat) : HeapUsage :=
  ⟨h.live + n, max h.peak (h.live + n)⟩

/-- Freeing a buffer preserves the peak reached while it was live. -/
def HeapUsage.release (h : HeapUsage) (n : Nat) : HeapUsage :=
  ⟨h.live - n, h.peak⟩

/-- A fill owns one index table from its allocation to the end of the copy loop. -/
def fillHeap (m w : Nat) (h : HeapUsage) : HeapUsage :=
  let bytes := (workspace m / 64) * w
  (h.allocate bytes).release bytes

/-- The workspace is allocated before the first fill and spans every pass. -/
def heapThroughFills (m w : Nat) : Nat → HeapUsage
  | 0 => (HeapUsage.mk 0 0).allocate (workspace m)
  | c + 1 => fillHeap m w (heapThroughFills m w c)

/-- Generation releases the workspace after all c successful fills. -/
def generationHeap (m w c : Nat) : HeapUsage :=
  (heapThroughFills m w c).release (workspace m)

/-- Freeing the index table exactly cancels its allocation, even on later passes. -/
theorem fill_balance (m w : Nat) (h : HeapUsage) :
    fillHeap m w h = ⟨h.live, max h.peak (h.live + lineCount m * w)⟩ := by
  simp only [fillHeap, HeapUsage.allocate, HeapUsage.release, Nat.add_sub_cancel,
    (lineAccounting m).2]

/-- The first pass attains the maximum. Every additional pass restores the
same live workspace and reaches the same peak. -/
theorem heap_after_fill (m w c : Nat) :
    heapThroughFills m w (c + 1) = ⟨workspace m, workspace m + lineCount m * w⟩ := by
  induction c with
  | zero =>
    rw [heapThroughFills, fill_balance, heapThroughFills]
    simp only [HeapUsage.allocate, Nat.zero_add, Nat.zero_max,
      Nat.max_eq_right (Nat.le_add_right _ _)]
  | succ c ih =>
    rw [heapThroughFills, fill_balance, ih]
    simp only [Nat.max_self]

/-- For any positive number of successful fills the exact peak consists of
one workspace and one table. Neither remains allocated on return. -/
theorem heap_exact (m w c : Nat) (hc : 0 < c) :
    (generationHeap m w c).peak = workspace m + lineCount m * w ∧
    (generationHeap m w c).live = 0 := by
  cases c with
  | zero => omega
  | succ c =>
    rw [generationHeap, heap_after_fill]
    exact ⟨rfl, Nat.sub_self _⟩

/-- The combined size fits the corresponding size_t at both supported widths. -/
theorem heap_fits (m w : Nat) (hmax : m ≤ 128) (hw : w = 4 ∨ w = 8) :
    workspace m + lineCount m * w < 2^(8 * w) := by
  unfold workspace lineCount
  rcases hw with rfl | rfl <;> omega

end QRCS.SCB.Model
