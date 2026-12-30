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

import Octets

/-!
QMAC-02. Framing of an octet string as an ordered sequence of 32-byte blocks.
The count is the original byte length, before the marker and any zero fill.
-/

set_option autoImplicit false

namespace QRCS.QMAC

/-- The marker occupies the next free byte even when the message is aligned. -/
def pad (n : Nat) : Bytes := 128 :: List.replicate (31 - n % 32) 0

/-- The padded message excludes the separately processed length block. -/
def padded (m : Bytes) : Bytes := m ++ pad m.length

/-- LE64 of the byte count, followed by 23 zero octets and a final 0x01. -/
def lengthBlock (n : Nat) : Block :=
  ⟨toLE 8 n ++ (List.replicate 23 0 ++ [1]), by simp [leWidth]⟩

/-- Recover the entire count in the admitted, nonwrapping length range. -/
theorem read_length (n : Nat) (hn : n < 2^64) :
    fromLE ((lengthBlock n).val.take 8) = n := by
  have h := leWidth 8 n
  unfold lengthBlock
  rw [List.take_append_of_le_length (Nat.le_of_eq h.symm), List.take_of_length_le (Nat.le_of_eq h)]
  exact readAfterWrite 8 n hn

theorem pad_length (n : Nat) : (pad n).length = 32 - n % 32 := by
  rw [pad, List.length_cons, List.length_replicate]
  omega

theorem pad_aligned (n : Nat) (h : n % 32 = 0) :
    pad n = 128 :: List.replicate 31 0 := by
  rw [pad, h]

theorem padded_length (m : Bytes) :
    (padded m).length = (m.length / 32 + 1) * 32 := by
  rw [padded, List.length_append, pad_length]
  omega

/-- Concatenate the ordered bytes of each block without changing byte order. -/
def serialize (bs : List Block) : Bytes := bs.flatMap Subtype.val

theorem serialize_append (xs ys : List Block) :
    serialize (xs ++ ys) = serialize xs ++ serialize ys :=
  List.flatMap_append

/-- A length-indexed split consumes every full block. The width proof excludes
both partial trailing blocks and silently discarded input. -/
private def splitBlocks : (k : Nat) → (bs : Bytes) → bs.length = k * 32 → List Block
  | 0, _, _ => []
  | k + 1, bs, h =>
    ⟨bs.take 32, by rw [List.length_take, Nat.min_eq_left (by omega)]⟩ ::
      splitBlocks k (bs.drop 32) (by rw [List.length_drop]; omega)

private theorem split_length (k : Nat) (bs : Bytes) (h : bs.length = k * 32) :
    (splitBlocks k bs h).length = k := by
  induction k generalizing bs with
  | zero => rfl
  | succ k ih => rw [splitBlocks, List.length_cons, ih]

private theorem split_serialize (k : Nat) (bs : Bytes) (h : bs.length = k * 32) :
    serialize (splitBlocks k bs h) = bs := by
  induction k generalizing bs with
  | zero => exact (List.eq_nil_of_length_eq_zero h).symm
  | succ k ih =>
    rw [splitBlocks]
    change bs.take 32 ++ serialize (splitBlocks k (bs.drop 32) _) = bs
    rw [ih, List.take_append_drop]

/-- Every full message block followed by one final padded block. -/
def body (m : Bytes) : List Block :=
  splitBlocks (m.length / 32 + 1) (padded m) (padded_length m)

/-- Processing order ends with the length block. -/
def frame (m : Bytes) : List Block := body m ++ [lengthBlock m.length]

theorem body_length (m : Bytes) : (body m).length = m.length / 32 + 1 :=
  split_length _ _ (padded_length m)

theorem serialize_body (m : Bytes) : serialize (body m) = padded m :=
  split_serialize _ _ (padded_length m)

theorem frame_length (m : Bytes) : (frame m).length = m.length / 32 + 2 := by
  rw [frame, List.length_append, body_length]
  rfl

theorem serialize_frame (m : Bytes) :
    serialize (frame m) = padded m ++ (lengthBlock m.length).val := by
  rw [frame, serialize_append, serialize_body]
  simp [serialize]

theorem frame_width (m : Bytes) :
    (serialize (frame m)).length = (m.length / 32 + 2) * 32 := by
  rw [serialize_frame, List.length_append, padded_length, (lengthBlock m.length).property]
  omega

end QRCS.QMAC
