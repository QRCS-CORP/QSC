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

import SpongePad

/-!
SCB-01. Byte-oriented sponge traces. The transition at a full rate block
uses the same 200-byte state function with 24 rounds for every call.
-/

set_option autoImplicit false
namespace QRCS.SCB

/-- Canonical byte order of the 1600-bit state, low lane byte first. -/
abbrev Lanes := Fin 200 → Octet

/-- Deterministic round-count-indexed Keccak operation. -/
abbrev Keccak := Nat → Lanes → Lanes

/-- A complete internal state and the bytes retained by incremental update. -/
structure Sponge where
  lanes : Lanes
  pending : Bytes

/-- Initialize every state byte to zero with an empty buffer. -/
def fresh : Sponge := ⟨fun _ => 0, []⟩

/-- XOR one byte, retaining its width. -/
def xorByte (x y : Octet) : Octet :=
  ⟨x.val ^^^ y.val, Nat.xor_lt_two_pow (n := 8) x.isLt y.isLt⟩

/-- XOR into the rate portion. Bytes beyond the rate use zero. -/
def absorbByte (K : Keccak) (r : Nat) (s : Sponge) (b : Octet) : Sponge :=
  let buf := s.pending ++ [b]
  if buf.length = r then
    ⟨K 24 (fun i => xorByte (s.lanes i) (buf.getD i.val 0)), []⟩
  else ⟨s.lanes, buf⟩

/-- Process each byte of the argument once in input order. -/
def feed (K : Keccak) (r : Nat) (s : Sponge) (x : Bytes) : Sponge :=
  x.foldl (absorbByte K r) s

theorem feed_append (K : Keccak) (r : Nat) (s : Sponge) (x y : Bytes) :
    feed K r s (x ++ y) = feed K r (feed K r s x) y :=
  List.foldl_append

/-- A partial block never reaches the rate. -/
theorem feed_position (K : Keccak) (r : Nat) (hr : 0 < r)
    (s : Sponge) (hs : s.pending.length < r) (x : Bytes) :
    (feed K r s x).pending.length = (s.pending.length + x.length) % r := by
  induction x generalizing s with
  | nil => exact (Nat.mod_eq_of_lt hs).symm
  | cons b bs ih =>
    have step : (absorbByte K r s b).pending.length = (s.pending.length + 1) % r := by
      unfold absorbByte
      simp only [List.length_append, List.length_cons, List.length_nil]
      split
      · next e => simp [e]
      · next e => simp only [List.length_append, List.length_cons, List.length_nil]
                  exact (Nat.mod_eq_of_lt (show s.pending.length + 1 < r by omega)).symm
    change (feed K r (absorbByte K r s b) bs).pending.length = _
    rw [ih _ (by rw [step]; exact Nat.mod_lt _ hr), step, Nat.mod_add_mod,
      List.length_cons, Nat.add_assoc, Nat.add_comm 1]

/-- Reading the first rate block after all padded blocks were processed. -/
def firstBlock (r : Nat) (s : Sponge) : Bytes :=
  (List.ofFn s.lanes).take r

/-- First n bytes of the first output block after an explicit encoded input. -/
def firstBytes (K : Keccak) (r n : Nat) (encoded : Bytes) : Bytes :=
  (firstBlock r (feed K r fresh encoded)).take n

theorem output_length (r n : Nat) (s : Sponge) (h : r ≤ 200) (hn : n ≤ r) :
    ((firstBlock r s).take n).length = n := by
  simp only [firstBlock, List.length_take, List.length_ofFn, Nat.min_eq_left h,
    Nat.min_eq_left hn]

/-- Finalize from the current position, including the shared last-byte case. -/
def finalizeBytes (K : Keccak) (r : Nat) (dom : Octet) (s : Sponge) : Sponge :=
  feed K r s ((finish r dom s.pending).drop s.pending.length)

/-- Finalizing the buffered state absorbs exactly the delimited transcript. -/
theorem seal_feed (K : Keccak) (r : Nat) (hr : 0 < r)
    (dom : Octet) (hd : dom.val < 128) (x : Bytes) :
    finalizeBytes K r dom (feed K r fresh x) = feed K r fresh (finish r dom x) := by
  have pos : (feed K r fresh x).pending.length = x.length % r := by
    simpa only [fresh, List.length_nil, Nat.zero_add] using feed_position K r hr fresh hr x
  unfold finalizeBytes
  rw [(finish_spec r hr dom hd _).2.2, List.drop_left, pos, Nat.mod_mod,
    (finish_spec r hr dom hd x).2.2, feed_append]

/-- The encoded input ends at a block boundary, so every byte was absorbed. -/
theorem sealed_empty (K : Keccak) (r : Nat) (hr : 0 < r)
    (dom : Octet) (hd : dom.val < 128) (x : Bytes) :
    (finalizeBytes K r dom (feed K r fresh x)).pending = [] := by
  rw [seal_feed K r hr dom hd, ← List.length_eq_zero_iff, feed_position K r hr fresh hr]
  simpa only [fresh, List.length_nil, Nat.zero_add] using (finish_spec r hr dom hd x).2.1

end QRCS.SCB
