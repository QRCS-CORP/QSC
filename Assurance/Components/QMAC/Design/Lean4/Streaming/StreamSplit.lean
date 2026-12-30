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

import FrameBytes

/-!
QMAC-03. Consume each complete 32-octet block in input order.
The remaining bytes are buffered unchanged, with no padding during update.
-/

set_option autoImplicit false

namespace QRCS.QMAC

/-- Extract the full blocks and retain the unique suffix shorter than one block. -/
def drain (m : Bytes) : List Block × Bytes :=
  if h : 32 ≤ m.length then
    let b : Block := ⟨m.take 32, by rw [List.length_take, Nat.min_eq_left h]⟩
    let rest := drain (m.drop 32)
    (b :: rest.1, rest.2)
  else
    ([], m)
termination_by m.length
decreasing_by rw [List.length_drop]; omega

theorem drain_empty : drain [] = ([], []) := by
  rw [drain]
  rfl

/-- A complete input prefix is emitted immediately, regardless of its value. -/
private theorem drain_cons (b : Block) (m : Bytes) :
    drain (b.val ++ m) = (b :: (drain m).1, (drain m).2) := by
  have h : 32 ≤ (b.val ++ m).length := by
    rw [List.length_append, b.property]
    omega
  rw [drain, dite_eq_left h]
  dsimp only
  rw [List.drop_left' b.property]
  congr 2
  exact Subtype.ext (List.take_left' b.property)

/-- Processing full blocks never discards, duplicates or permutes input bytes. -/
theorem drain_rebuild (m : Bytes) : serialize (drain m).1 ++ (drain m).2 = m := by
  rw [drain]
  split
  · change (m.take 32 ++ serialize (drain (m.drop 32)).1) ++ (drain (m.drop 32)).2 = m
    rw [List.append_assoc, drain_rebuild (m.drop 32), List.take_append_drop]
  · rfl
termination_by m.length
decreasing_by rw [List.length_drop]; omega

/-- The buffer occupancy is the message length modulo the block size. -/
theorem drain_pos (m : Bytes) : (drain m).2.length = m.length % 32 := by
  rw [drain]
  split
  · change (drain (m.drop 32)).2.length = _
    rw [drain_pos (m.drop 32), List.length_drop]
    omega
  · change m.length = _
    omega
termination_by m.length
decreasing_by rw [List.length_drop]; omega

theorem drain_short (m : Bytes) : (drain m).2.length < 32 := by
  rw [drain_pos]
  omega

/-- The number of absorbed blocks is the integer quotient of the byte count. -/
theorem drain_size (m : Bytes) : (drain m).1.length = m.length / 32 := by
  rw [drain]
  split
  · change (drain (m.drop 32)).1.length + 1 = _
    rw [drain_size (m.drop 32), List.length_drop]
    omega
  · change 0 = _
    omega
termination_by m.length
decreasing_by rw [List.length_drop]; omega

/-- Serialization followed by draining recovers every block and the short tail. -/
theorem drain_blocks (bs : List Block) (r : Bytes) (hr : r.length < 32) :
    drain (serialize bs ++ r) = (bs, r) := by
  induction bs with
  | nil =>
    change drain r = ([], r)
    rw [drain, dite_eq_right (Nat.not_le.mpr hr)]
  | cons b bs ih =>
    change drain ((b.val ++ serialize bs) ++ r) = _
    rw [List.append_assoc, drain_cons, ih]

/-- A block sequence is determined by the concatenation of its octets. -/
theorem serialize_injective (as bs : List Block) (eq : serialize as = serialize bs) :
    as = bs := by
  have h := drain_blocks as [] (by decide)
  rw [eq, drain_blocks bs [] (by decide)] at h
  exact (congrArg Prod.fst h).symm

/-- On a later call, only the earlier short suffix joins the new input. -/
theorem drain_append (a b : Bytes) :
    drain (a ++ b) =
      ((drain a).1 ++ (drain ((drain a).2 ++ b)).1, (drain ((drain a).2 ++ b)).2) := by
  have h := drain_blocks ((drain a).1 ++ (drain ((drain a).2 ++ b)).1)
    (drain ((drain a).2 ++ b)).2 (drain_short _)
  rw [serialize_append, List.append_assoc, drain_rebuild, ← List.append_assoc,
    drain_rebuild] at h
  exact h

end QRCS.QMAC
