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

import StreamFinal

/-! QSA-LEAN-01. QMAC-03 exact streaming, finalization and polynomial recurrence. -/

set_option autoImplicit false
open Polynomial
namespace QRCS.QMAC

/-- Exact buffered fold for arbitrary partitions and fixed, arbitrary subkeys.
The single-call comparison is restricted to positive, representable messages.
Initialization followed by immediate finalization is stated separately. -/
theorem streaming :
    encode zeroBlock = 0 ∧
    (∀ h y b : Block, encode (absorb h y b) = (encode y + encode b) * encode h) ∧
    (∀ h y : Block, ∀ bs : List Block,
      encode (bs.foldl (absorb h) y) =
        encode y * (encode h)^bs.length + (blockPoly bs).eval (encode h)) ∧
    (∀ h : Block, ∀ s : StreamState, ∀ a b : Bytes,
      advance h s (a ++ b) = advance h (advance h s a) b) ∧
    (∀ h : Block, ∀ first rest : List Bytes, (first ++ rest).flatten.length < 2^64 →
      (runChunks h first).count < 2^64) ∧
    (∀ h f : Block, ∀ cs : List Bytes, cs.flatten.length < 2^64 →
      (runChunks h cs).count = cs.flatten.length ∧
      (runChunks h cs).pending.length = cs.flatten.length % 32 ∧
      (drain cs.flatten).1.length = cs.flatten.length / 32 ∧
      serialize (drain cs.flatten).1 ++ (runChunks h cs).pending = cs.flatten ∧
      (runChunks h cs).acc = (drain cs.flatten).1.foldl (absorb h) zeroBlock ∧
      (drain cs.flatten).1 ++ [suffixBlock (runChunks h cs), lengthBlock (runChunks h cs).count]
        = frame cs.flatten ∧
      finishAcc h (runChunks h cs) = (frame cs.flatten).foldl (absorb h) zeroBlock ∧
      streamTag h f cs = xorBlock ((frame cs.flatten).foldl (absorb h) zeroBlock) f ∧
      encode (streamTag h f cs) = (messagePoly cs.flatten).eval (encode h) + encode f) ∧
    (∀ h f : Block, ∀ cs ds : List Bytes, cs.flatten = ds.flatten →
      runChunks h cs = runChunks h ds ∧ streamTag h f cs = streamTag h f ds) ∧
    (∀ sizeMax : ℕ, ∀ h f : Block, ∀ cs : List Bytes,
      admitted sizeMax cs → singleDomain sizeMax cs.flatten →
      streamTag h f cs = singleTag h f cs.flatten) ∧
    (suffixBlock startState).val = 128 :: List.replicate 31 0 ∧
    (lengthBlock 0).val = List.replicate 31 0 ++ [1] ∧
    frame [] = [suffixBlock startState, lengthBlock 0] ∧
    (∀ h f : Block, encode (streamTag h f []) =
      encode (suffixBlock startState) * (encode h)^2 +
      encode (lengthBlock 0) * encode h + encode f) := by
  refine ⟨encode_zeroBlock, encode_absorb, horner_acc, advance_append, prefix_count,
    ?_, ?_, ?_, rfl, rfl, empty_blocks, empty_tag⟩
  · intro h f cs _
    obtain ⟨ha, hp, hc, hr⟩ := run_spec h cs
    refine ⟨hc, hr, drain_size _, ?_, ha, final_blocks h cs, finish_fold h cs, ?_,
      stream_eval h f cs⟩
    · rw [hp, drain_rebuild]
    · rw [streamTag, finishTag, finish_fold]
  · intro h f cs ds same
    exact ⟨same_state h cs ds same, partition_tag h f cs ds same⟩
  · exact fun _ h f cs _ _ => single_agrees h f cs

end QRCS.QMAC
