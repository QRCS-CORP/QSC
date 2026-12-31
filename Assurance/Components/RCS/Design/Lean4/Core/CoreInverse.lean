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

import RcsReference

/-! QSA-LEAN-03. RCS-01, exact inversion of the specified 32-byte block transform. -/

set_option autoImplicit false
namespace QRCS.RCS
open Model

/-- The reference byte loop and the column state give the same block.
For every one of the four profiles, every fixed schedule and every block,
the explicit reverse computation cancels either forward model in both orders. -/
theorem coreInverse :
    (∀ i : Fin 32, offset (col i) (row i) = i) ∧
    (∀ c : Fin 8, ∀ r : Fin 4, col (offset c r) = c ∧ row (offset c r) = r) ∧
    (∀ b : Block, pack (unpack b) = b) ∧
    (∀ s : State, unpack (pack s) = s) ∧
    (∀ x : Byte, unsubByte (subByte x) = x ∧ subByte (unsubByte x) = x) ∧
    (∀ x : Column, unmixColumn (mixColumn x) = x ∧ mixColumn (unmixColumn x) = x) ∧
    (∀ s : State, unshift (shift s) = s ∧ shift (unshift s) = s) ∧
    (∀ k : Block, ∀ s : State, addKey k (addKey k s) = s ∧
      undoFull k (fullRound k s) = s ∧ fullRound k (undoFull k s) = s ∧
      lastRound k s = addKey k (subRows s) ∧
      undoLast k (lastRound k s) = s ∧ lastRound k (undoLast k s) = s) ∧
    (∀ k : Block, ∃ s : State, lastRound k s ≠ fullRound k s) ∧
    (∀ t : Nat, ∀ ks : Schedule t, ∀ b : Block, ∀ n : Nat, ∀ h : n ≤ t,
      unpack (refLoop ks b n h) = forward n (restrictKeys ks n h) (unpack b)) ∧
    (∀ p : Profile, (rounds p - 1) + 1 = rounds p ∧
      (p, rounds p) ∈ [(.r256, 14), (.r256extended, 22), (.r512, 21), (.r512extended, 30)] ∧
      (∃ ks : Schedule (rounds p), ks 0 ≠ endKey ks) ∧
      ∀ ks : Schedule (rounds p), ∀ b : Block,
        refBlock p ks b = encryptBlock p ks b ∧
        reverseBlock p ks (encryptBlock p ks b) = b ∧
        encryptBlock p ks (reverseBlock p ks b) = b ∧
        reverseBlock p ks (refBlock p ks b) = b ∧
        refBlock p ks (reverseBlock p ks b) = b) := by
  refine ⟨encode_offset, decode_offset, pack_unpack, unpack_pack, byte_inverse, column_inverse,
    row_inverse, ?_, different_last, fun _ => ref_loop_eq, ?_⟩
  · intro k s
    exact ⟨key_inverse k s, (full_inverse k s).1, (full_inverse k s).2, rfl, last_inverse k s⟩
  · intro p
    refine ⟨(profile_rounds p).1, (profile_rounds p).2, distinct_endpoints p, ?_⟩
    intro ks b
    obtain ⟨left, right⟩ := block_inverse p ks b
    refine ⟨reference_eq p ks b, left, right, ?_, ?_⟩
    · rw [reference_eq, left]
    · rw [reference_eq, right]

end QRCS.RCS
