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

import KeccakSqueeze

/-!
QSA-LEAN-10. The byte sponge uses the SCB absorption state, delimited
padding and 24-round transition. Domain separation here concerns encoded
inputs. The theorem makes no claim that their digests always differ.
-/

set_option autoImplicit false
namespace QRCS.Keccak
open QRCS.SCB

/-- Absorb a complete padded message and read n output bytes starting
with the state produced by absorption of the last rate block. -/
def sponge (K : QRCS.SCB.Keccak) (r : Nat) (d : Octet) (x : Bytes) (n : Nat) : Bytes :=
  squeeze (K 24) r (feed K r fresh (finish r d x)).lanes n

/-- Every sequence of updates, including empty chunks, preserves byte order. -/
theorem feed_parts (K : QRCS.SCB.Keccak) (r : Nat) (s : Sponge) (parts : List Bytes) :
    parts.foldl (feed K r) s = feed K r s parts.flatten := by
  induction parts generalizing s with
  | nil => rfl
  | cons x xs ih =>
    rw [List.foldl_cons, List.flatten_cons, feed_append, ih]

/-- Outputs up to one rate block agree with the existing first-byte reader. -/
theorem sponge_first (K : QRCS.SCB.Keccak) (r : Nat) (d : Octet) (x : Bytes)
    (n : Nat) (h : n ≤ r) :
    sponge K r d x n = firstBytes K r n (finish r d x) := by
  rw [sponge, squeeze_first (K 24) r _ n h, firstBytes, firstBlock,
      List.take_take, Nat.min_eq_left h]

/-- Absorption is independent of partitioning. Finalization consumes exactly
the padded transcript and ends on a block boundary before squeezing. -/
theorem absorption :
    ∀ (K : QRCS.SCB.Keccak) (r : Nat) (d : Octet) (x : Bytes) (parts : List Bytes)
      (n : Nat), 0 < r → d.val < 128 → parts.flatten = x →
      parts.foldl (feed K r) fresh = feed K r fresh x ∧
      finalizeBytes K r d (parts.foldl (feed K r) fresh) = feed K r fresh (finish r d x) ∧
      (finalizeBytes K r d (parts.foldl (feed K r) fresh)).pending = [] ∧
      squeeze (K 24) r (finalizeBytes K r d (parts.foldl (feed K r) fresh)).lanes n =
        sponge K r d x n ∧
      (finish r d x).length = (x.length / r + 1) * r ∧
      (finish r d x).length % r = 0 ∧
      (n ≤ r → sponge K r d x n = firstBytes K r n (finish r d x)) := by
  intro K r d x parts n hr hd hx
  have hf := feed_parts K r fresh parts
  rw [hx] at hf
  have hs := seal_feed K r hr d hd x
  have hp := finish_spec r hr d hd x
  rw [hf]
  refine ⟨rfl, hs, sealed_empty K r hr d hd x, ?_, hp.1, hp.2.1, sponge_first K r d x n⟩
  rw [hs, sponge]

/-- SHA3 and SHAKE encode distinct domain bytes. The final bit shares the
last rate byte when one position remains. An aligned input, including an
empty input, receives a full extra block at every positive rate. -/
theorem delimiters :
    ∀ (r : Nat) (x : Bytes), 0 < r →
      (0x06 : Octet).val < 128 ∧ (0x1f : Octet).val < 128 ∧
      finish r 0x06 x ≠ finish r 0x1f x ∧
      (x.length % r + 1 = r →
        finish r 0x06 x = x ++ [0x86] ∧ finish r 0x1f x = x ++ [0x9f]) ∧
      (x.length % r + 1 < r →
        finish r 0x06 x = x ++ ([0x06] ++ List.replicate (r - x.length % r - 2) 0 ++ [0x80]) ∧
        finish r 0x1f x = x ++ ([0x1f] ++ List.replicate (r - x.length % r - 2) 0 ++ [0x80])) ∧
      (x.length % r = 0 →
        (finish r 0x06 x).length = x.length + r ∧
        (finish r 0x1f x).length = x.length + r) := by
  intro r x hr
  have ha := finish_spec r hr 0x06 (by decide) x
  have hb := finish_spec r hr 0x1f (by decide) x
  refine ⟨by decide, by decide, ?_, ?_, ?_, ?_⟩
  · intro he
    have eq := congrArg (fun z : Bytes => (z.drop x.length).head?) he
    change ((finish r 0x06 x).drop x.length).head? =
      ((finish r 0x1f x).drop x.length).head? at eq
    rw [ha.2.2, hb.2.2, List.drop_left, List.drop_left] at eq
    by_cases h : x.length % r + 1 = r
    · rw [ite_eq_left h, ite_eq_left h] at eq
      exact (show some (0x86 : Octet) ≠ some 0x9f by decide) eq
    · rw [ite_eq_right h, ite_eq_right h] at eq
      exact (show some (0x06 : Octet) ≠ some 0x1f by decide) eq
  · intro h
    rw [ha.2.2, hb.2.2, ite_eq_left h, ite_eq_left h]
    exact ⟨rfl, rfl⟩
  · intro h
    have hn : x.length % r + 1 ≠ r := by omega
    rw [ha.2.2, hb.2.2, ite_eq_right hn, ite_eq_right hn]
    exact ⟨rfl, rfl⟩
  · intro h
    have hm := Nat.mod_add_div x.length r
    rw [h, Nat.zero_add, Nat.mul_comm] at hm
    rw [ha.1, hb.1, Nat.add_mul, Nat.one_mul, hm]
    exact ⟨rfl, rfl⟩

end QRCS.Keccak
