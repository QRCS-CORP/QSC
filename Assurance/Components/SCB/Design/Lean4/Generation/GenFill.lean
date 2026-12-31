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

import GenMemory
import GenOutput
import CostTranscript

/-!
SCB-04. Compare the incremental copy and hash operations with an indexed
description of the workspace and the single message supplied to SHA3.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- One 64-byte prefix per rate block. The unused tail is skipped. -/
def fillBlock (K : Keccak) (p : Profile) (key : Bytes) (i : Nat) : Bytes :=
  (firstBlock (rate p) (shakeAt K p key i)).take 64

theorem fill_block_length (K : Keccak) (p : Profile) (key : Bytes) (i : Nat) :
    (fillBlock K p key i).length = 64 :=
  output_length _ _ _ (sizes p).2.1 (by cases p <;> decide)

/-- Reference transcript for n completed lines. The key is first.
At a checkpoint include the contents after the current write. -/
def hashPrefix (m : Nat) (key buf : Bytes) (blocks : Nat → Bytes) : Nat → Bytes
  | 0 => key
  | i + 1 =>
    let fields := hashPrefix m key buf blocks i ++ indexLE64 i ++ indexLE64 (scatter m i)
    if (i + 1) % 4096 = 0 then fields ++ afterLines m buf blocks (i + 1) else fields

/-- The workspace, incremental SHA3 and next SHAKE rate block. -/
structure FillState where
  memory : Bytes
  hash : Sponge
  stream : Sponge

/-- One execution of the copy loop. The two SHA3 field updates are separate.
The SCB-03 line record selects the optional full-buffer update. -/
def copyStep (K : Keccak) (p : Profile) (m : Nat) (table : Nat → Nat)
    (i : Nat) (s : FillState) : FillState :=
  let bytes := (firstBlock (rate p) s.stream).take 64
  let buf := writeLine s.memory (table i) bytes
  let x := lineInput m table i
  let h := feed K (rate p) s.hash x.position
  let h := feed K (rate p) h x.destinationLine
  let h := if x.bufferBytes = 0 then h else feed K (rate p) h buf
  ⟨buf, h, ⟨K 24 s.stream.lanes, []⟩⟩

/-- Take the supplied workspace as is. The caller has already absorbed the key. -/
def runLines (K : Keccak) (p : Profile) (m : Nat) (table : Nat → Nat)
    (key buf : Bytes) (initialHash : Sponge) : Nat → FillState
  | 0 => ⟨buf, initialHash, beginXof K (rate p) key [] []⟩
  | i + 1 => copyStep K p m table i (runLines K p m table key buf initialHash i)

/-- Incremental updates agree with the explicit interleaved transcript at
every prefix. Table entries need only satisfy the SCB-02 assignments. -/
theorem run_lines_spec (K : Keccak) (p : Profile) (m : Nat) (table : Nat → Nat)
    (key buf : Bytes) (hm : 0 < m) (ht : populated m table)
    (n : Nat) (hn : n ≤ lineCount m) :
    runLines K p m table key buf (feed K (rate p) fresh key) n =
      ⟨afterLines m buf (fillBlock K p key) n,
       feed K (rate p) fresh (hashPrefix m key buf (fillBlock K p key) n),
       shakeAt K p key n⟩ := by
  induction n with
  | zero => rfl
  | succ n ih =>
    have hi : n < lineCount m := hn
    have slot := table_read m n hm hi table ht
    have positive : workspace m ≠ 0 := by unfold workspace; omega
    rw [runLines, ih (Nat.le_of_lt hi), afterLines, hashPrefix]
    have stride : (256 * 1024) / 64 = (4096 : Nat) := by decide
    by_cases h : (n + 1) % 4096 = 0
    · simp only [copyStep, lineInput, stride, slot, h, ↓reduceIte, positive, feed_append]
      rfl
    · simp only [copyStep, lineInput, stride, slot, h, ↓reduceIte, feed_append]
      rfl

/-- A prefix preserves exactly the lines that have not been visited in
this pass. For later passes those lines come from the preceding pass. -/
theorem line_persistence (K : Keccak) (p : Profile) (m : Nat) (key buf : Bytes)
    (hm : 0 < m) (hb : buf.length = workspace m) (n : Nat) (hn : n ≤ lineCount m) :
    let mem := afterLines m buf (fillBlock K p key) n
    mem.length = workspace m ∧
    ∀ i, i < lineCount m → lineSlice mem (scatter m i) =
      (if i < n then fillBlock K p key i else lineSlice buf (scatter m i)) :=
  after_lines_spec m buf _ n hm hb (fill_block_length K p key) hn

end QRCS.SCB.Model
