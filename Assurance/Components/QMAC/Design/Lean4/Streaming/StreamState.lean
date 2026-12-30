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

import StreamSplit
import StreamHorner

/-!
QMAC-03. The state after successful initialization or an update.
The buffer contains only live bytes. Its unused storage has no mathematical value.
-/

set_option autoImplicit false
namespace QRCS.QMAC

/-- The three data components observable by the next update or finalization. -/
structure StreamState where
  /-- Canonically encoded 256-bit accumulator. -/
  acc : Block
  /-- Unprocessed bytes in increasing address order. -/
  pending : Bytes
  /-- Original byte count before padding. -/
  count : Nat
  /-- A full block is consumed immediately. -/
  short : pending.length < 32

/-- Cleared accumulator, empty pending suffix and zero original length. -/
def startState : StreamState := ⟨zeroBlock, [], 0, by decide⟩

/-- Fill a partial block first, absorb all available full blocks, then save the suffix. -/
def advance (h : Block) (s : StreamState) (chunk : Bytes) : StreamState :=
  let m := s.pending ++ chunk
  ⟨(drain m).1.foldl (absorb h) s.acc, (drain m).2, s.count + chunk.length, drain_short m⟩

/-- Input chunks are processed in the order received. -/
def runChunks (h : Block) (chunks : List Bytes) : StreamState :=
  chunks.foldl (advance h) startState

/-- Empty mathematical chunks are identities. They need no API call. -/
theorem advance_nil (h : Block) (s : StreamState) : advance h s [] = s := by
  have he : drain s.pending = ([], s.pending) := drain_blocks [] s.pending s.short
  simp only [advance, List.append_nil, he, List.foldl_nil, List.length_nil, Nat.add_zero]

/-- A call boundary preserves the entire state, including a pending partial block. -/
theorem advance_append (h : Block) (s : StreamState) (a b : Bytes) :
    advance h s (a ++ b) = advance h (advance h s a) b := by
  simp only [advance, ← List.append_assoc, drain_append (s.pending ++ a) b,
    List.foldl_append, List.length_append, Nat.add_assoc]

/-- Arbitrary segmentation agrees with a single update, from any state. -/
theorem fold_updates (h : Block) (s : StreamState) (chunks : List Bytes) :
    chunks.foldl (advance h) s = advance h s chunks.flatten := by
  induction chunks generalizing s with
  | nil => exact (advance_nil h s).symm
  | cons c cs ih =>
    rw [List.flatten_cons, advance_append, List.foldl_cons, ih]

theorem run_single (h : Block) (chunks : List Bytes) :
    runChunks h chunks = advance h startState chunks.flatten :=
  fold_updates h startState chunks

/-- A canonical description of the state after any prefix of the stream. -/
theorem run_spec (h : Block) (chunks : List Bytes) :
    (runChunks h chunks).acc = (drain chunks.flatten).1.foldl (absorb h) zeroBlock ∧
    (runChunks h chunks).pending = (drain chunks.flatten).2 ∧
    (runChunks h chunks).count = chunks.flatten.length ∧
    (runChunks h chunks).pending.length = chunks.flatten.length % 32 := by
  rw [run_single]
  simp only [advance, startState, List.nil_append, Nat.zero_add, true_and]
  exact drain_pos _

/-- The count of every prefix fits the LE64 field when the complete message does. -/
theorem prefix_count (h : Block) (first rest : List Bytes)
    (bound : (first ++ rest).flatten.length < 2^64) :
    (runChunks h first).count < 2^64 := by
  rw [(run_spec h first).2.2.1]
  rw [List.flatten_append, List.length_append] at bound
  omega

/-- No update can change the interpretation of a previous call boundary. -/
theorem same_state (h : Block) (cs ds : List Bytes) (same : cs.flatten = ds.flatten) :
    runChunks h cs = runChunks h ds := by
  rw [run_single, run_single, same]

end QRCS.QMAC
