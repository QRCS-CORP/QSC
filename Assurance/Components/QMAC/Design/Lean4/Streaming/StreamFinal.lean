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

import Framing
import StreamState

/-!
QMAC-03. Finalization consumes the live suffix and the original byte count.
Only the last two blocks are built from the state. The reference path frames
the complete input independently, using QMAC-02.
-/

set_option autoImplicit false
open Polynomial
namespace QRCS.QMAC

/-- Complete the short suffix with a marker and the necessary zero octets. -/
def suffixBlock (s : StreamState) : Block :=
  ⟨s.pending ++ pad s.pending.length, by
    rw [List.length_append, pad_length, Nat.mod_eq_of_lt s.short]
    have := s.short
    omega⟩

/-- Absorb the padded suffix and then the little-endian byte count. -/
def finishAcc (h : Block) (s : StreamState) : Block :=
  absorb h (absorb h s.acc (suffixBlock s)) (lengthBlock s.count)

/-- The output is a 32-byte little-endian block with one final mask. -/
def finishTag (h f : Block) (s : StreamState) : Block := xorBlock (finishAcc h s) f

/-- Tag an ordered sequence of mathematical chunks. -/
def streamTag (h f : Block) (cs : List Bytes) : Block :=
  finishTag h f (runChunks h cs)

/-- Native calls require a representable positive byte count for every update.
The empty list models initialization followed immediately by finalization. -/
def admitted (sizeMax : ℕ) (cs : List Bytes) : Prop :=
  cs.flatten.length < 2^64 ∧ ∀ c ∈ cs, 0 < c.length ∧ c.length ≤ sizeMax

/-- A single update has an additional bound on the complete input length. -/
def singleDomain (sizeMax : ℕ) (m : Bytes) : Prop :=
  0 < m.length ∧ m.length ≤ sizeMax ∧ m.length < 2^64

/-- Model the single-call path only on its declared domain. -/
def singleTag (h f : Block) (m : Bytes) : Block :=
  finishTag h f (advance h startState m)

/-- Only the bytes after the last complete block go into the padding block. -/
theorem suffix_correct (h : Block) (cs : List Bytes) :
    (suffixBlock (runChunks h cs)).val = (drain cs.flatten).2 ++ pad cs.flatten.length := by
  obtain ⟨_, hp, _, hr⟩ := run_spec h cs
  change (runChunks h cs).pending ++ pad (runChunks h cs).pending.length = _
  rw [hr, hp, pad, Nat.mod_mod, ← pad]

/-- The actual absorbed block sequence is exactly the QMAC-02 frame. -/
theorem final_blocks (h : Block) (cs : List Bytes) :
    (drain cs.flatten).1 ++ [suffixBlock (runChunks h cs), lengthBlock (runChunks h cs).count]
      = frame cs.flatten := by
  rw [(run_spec h cs).2.2.1, frame]
  change (drain cs.flatten).1 ++ ([suffixBlock (runChunks h cs)] ++ [lengthBlock cs.flatten.length]) = _
  rw [← List.append_assoc]
  apply congrArg (fun bs => bs ++ [lengthBlock cs.flatten.length])
  apply serialize_injective
  rw [serialize_append, serialize_body]
  have single (b : Block) : serialize [b] = b.val := by simp [serialize]
  rw [single, suffix_correct, ← List.append_assoc, drain_rebuild]
  rfl

/-- Streaming and the independent complete-frame fold agree before masking. -/
theorem finish_fold (h : Block) (cs : List Bytes) :
    finishAcc h (runChunks h cs) = (frame cs.flatten).foldl (absorb h) zeroBlock := by
  rw [← final_blocks h cs, List.foldl_append, finishAcc, (run_spec h cs).1]
  rfl

/-- Evaluate the exact framed polynomial and add the single final mask. -/
theorem stream_eval (h f : Block) (cs : List Bytes) :
    encode (streamTag h f cs) = (messagePoly cs.flatten).eval (encode h) + encode f := by
  rw [streamTag, finishTag, encode_xor, finish_fold, horner_zero]
  rfl

theorem partition_tag (h f : Block) (cs ds : List Bytes) (same : cs.flatten = ds.flatten) :
    streamTag h f cs = streamTag h f ds := by
  rw [streamTag, streamTag, same_state h cs ds same]

theorem single_agrees (h f : Block) (cs : List Bytes) :
    streamTag h f cs = singleTag h f cs.flatten := by
  rw [streamTag, run_single]
  rfl

/-- A zero-update stream has exactly one full padding block and one count block. -/
theorem empty_blocks : frame [] = [suffixBlock startState, lengthBlock 0] := by
  have he := final_blocks zeroBlock []
  rw [List.flatten_nil, drain_empty] at he
  exact he.symm

/-- Empty streaming includes both powers even though no input block was supplied. -/
theorem empty_tag (h f : Block) :
    encode (streamTag h f []) =
      encode (suffixBlock startState) * (encode h)^2 +
      encode (lengthBlock 0) * encode h + encode f := by
  change encode (xorBlock (absorb h (absorb h zeroBlock (suffixBlock startState))
    (lengthBlock 0)) f) = _
  rw [encode_xor, encode_absorb, encode_absorb, encode_zeroBlock, zero_add,
      add_mul, mul_assoc, sq]

end QRCS.QMAC
