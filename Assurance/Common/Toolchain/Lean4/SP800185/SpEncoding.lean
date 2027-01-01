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

import LeftEncode
import SpongeCore

/-!
QSA-LEAN-11. SP 800-185 encoding for QSC byte strings and integer fields
below 2^64. The split functions are left inverses on the stated encodings.
Their behavior on malformed input is outside the specification.
-/

set_option autoImplicit false
namespace QRCS.SP800185
open QRCS.SCB

/-- Place the digit count after the same big-endian digits. -/
private def moveWidth : Bytes → Bytes
  | [] => []
  | k :: ds => ds ++ [k]

/-- The QSC right encoding of a nonnegative integer. -/
def rightEncode (n : Nat) : Bytes := moveWidth (leftEncode n)

/-- The field carries the bit count of its payload. -/
def encodeString (x : Bytes) : Bytes := leftEncode (x.length * 8) ++ x

/-- The alignment width is encoded in bytes. Pad only a partial block. -/
def bytepad (r : Nat) (x : Bytes) : Bytes := align r (leftEncode r ++ x)

/-- Recover a leading left-encoded number and its remaining input. -/
def splitLeft : Bytes → Nat × Bytes
  | [] => (0, [])
  | k :: bs => (readBE (bs.take k.val), bs.drop k.val)

/-- Recover a trailing right-encoded number and its preceding input. -/
def splitRight (x : Bytes) : Bytes × Nat :=
  match x.reverse with
  | [] => ([], 0)
  | k :: bs => ((bs.drop k.val).reverse, readBE (bs.take k.val).reverse)

/-- Read an encoded byte string and leave all subsequent fields intact. -/
def splitString (x : Bytes) : Bytes × Bytes :=
  let p := splitLeft x
  (p.2.take (p.1 / 8), p.2.drop (p.1 / 8))

theorem splitLeft_ok (n : Nat) (t : Bytes) (hn : n < 2^64) :
    splitLeft (leftEncode n ++ t) = (n, t) := by
  obtain ⟨k, ds, h, hw, _, _, hd, _⟩ := left_spec n hn
  rw [h, List.cons_append, splitLeft, hw, List.take_left, List.drop_left, hd]

theorem splitRight_ok (n : Nat) (t : Bytes) (hn : n < 2^64) :
    splitRight (t ++ rightEncode n) = (t, n) := by
  obtain ⟨k, ds, h, hw, _, _, hd, _⟩ := left_spec n hn
  have len : k.val = ds.reverse.length := by rw [List.length_reverse, hw]
  rw [rightEncode, h, moveWidth, splitRight, List.reverse_append, List.reverse_append]
  change (((ds.reverse ++ t.reverse).drop k.val).reverse,
    readBE ((ds.reverse ++ t.reverse).take k.val).reverse) = (t, n)
  rw [len, List.drop_left, List.take_left, List.reverse_reverse, List.reverse_reverse, hd]

theorem rightEncode_inj (n m : Nat) (hn : n < 2^64) (hm : m < 2^64)
    (he : rightEncode n = rightEncode m) : n = m := by
  have eq : [] ++ rightEncode n = [] ++ rightEncode m := he
  have parsed := congrArg splitRight eq
  rw [splitRight_ok n [] hn, splitRight_ok m [] hm] at parsed
  exact congrArg Prod.snd parsed

/-- Width is minimal, positive and bounded. The two byte orders of the width
allow independent recovery at opposite ends of arbitrary byte sequences. -/
theorem integerEncoding :
    (∀ n : Nat, n < 2^64 →
      ∃ (k : Octet) (ds : Bytes), leftEncode n = k :: ds ∧ rightEncode n = ds ++ [k] ∧
        k.val = ds.length ∧ 1 ≤ k.val ∧ k.val ≤ 8 ∧ readBE ds = n ∧ n < 256^k.val ∧
        (∀ w : Nat, 0 < w → n < 256^w → k.val ≤ w)) ∧
    (∀ (n : Nat) (t : Bytes), n < 2^64 →
      splitLeft (leftEncode n ++ t) = (n, t) ∧ splitRight (t ++ rightEncode n) = (t, n)) ∧
    (∀ n m : Nat, n < 2^64 → m < 2^64 → rightEncode n = rightEncode m → n = m) ∧
    leftEncode 0 = [1, 0] ∧ rightEncode 0 = [0, 1] ∧ rightEncode 256 = [1, 0, 2] := by
  refine ⟨?_, fun n t hn => ⟨splitLeft_ok n t hn, splitRight_ok n t hn⟩,
    rightEncode_inj, rfl, rfl, rfl⟩
  intro n hn
  obtain ⟨k, ds, h, spec⟩ := left_spec n hn
  exact ⟨k, ds, h, by rw [rightEncode, h, moveWidth], spec⟩

theorem splitString_ok (x t : Bytes) (hx : x.length * 8 < 2^64) :
    splitString (encodeString x ++ t) = (x, t) := by
  rw [splitString, encodeString, List.append_assoc, splitLeft_ok _ _ hx]
  change ((x ++ t).take (x.length * 8 / 8), (x ++ t).drop (x.length * 8 / 8)) = (x, t)
  rw [Nat.mul_div_cancel _ (by decide : 0 < 8), List.take_left, List.drop_left]

private theorem separate (x y a b : Bytes) (hx : x.length * 8 < 2^64)
    (hy : y.length * 8 < 2^64) (he : encodeString x ++ a = encodeString y ++ b) :
    x = y ∧ a = b := by
  have parsed := congrArg splitString he
  rw [splitString_ok x a hx, splitString_ok y b hy] at parsed
  exact ⟨congrArg Prod.fst parsed, congrArg Prod.snd parsed⟩

/-- The encoded string can be parsed in front of any suffix. Consecutive
name and customization fields determine both strings and the entire suffix. -/
theorem stringFraming :
    (∀ x t : Bytes, x.length * 8 < 2^64 →
      splitString (encodeString x ++ t) = (x, t)) ∧
    (∀ x y a b : Bytes, x.length * 8 < 2^64 → y.length * 8 < 2^64 →
      encodeString x ++ a = encodeString y ++ b → x = y ∧ a = b) ∧
    (∀ n s m u a b : Bytes, n.length * 8 < 2^64 → s.length * 8 < 2^64 →
      m.length * 8 < 2^64 → u.length * 8 < 2^64 →
      encodeString n ++ encodeString s ++ a = encodeString m ++ encodeString u ++ b →
      n = m ∧ s = u ∧ a = b) := by
  refine ⟨splitString_ok, separate, ?_⟩
  intro n s m u a b hn hs hm hu he
  rw [List.append_assoc, List.append_assoc] at he
  obtain ⟨names, rest⟩ := separate n m _ _ hn hm he
  exact ⟨names, separate s u a b hs hu rest⟩

/-- The rate prefix and input survive zero alignment. Exact multiples are
unchanged and the following domain padding is independent of the preamble. -/
theorem bytePadding :
    ∀ (r : Nat) (x : Bytes), 0 < r →
      (bytepad r x).length % r = 0 ∧
      (leftEncode r ++ x).length ≤ (bytepad r x).length ∧
      (bytepad r x).length < (leftEncode r ++ x).length + r ∧
      bytepad r x = (leftEncode r ++ x) ++
        List.replicate ((bytepad r x).length - (leftEncode r ++ x).length) 0 ∧
      (bytepad r x = leftEncode r ++ x ↔ (leftEncode r ++ x).length % r = 0) ∧
      (∀ t : Bytes, (bytepad r x ++ t).take (leftEncode r ++ x).length = leftEncode r ++ x) ∧
      (∀ (d : Octet) (t : Bytes), finish r d (bytepad r x ++ t) =
        bytepad r x ++ finish r d t) := by
  intro r x hr
  obtain ⟨ha, hb, hc, hd⟩ := align_spec r hr (leftEncode r ++ x)
  refine ⟨ha, hb, hc, hd, ?_, ?_, fun d t => finish_align r hr d (leftEncode r ++ x) t⟩
  · constructor
    · intro he
      rw [← he]
      exact ha
    · intro h
      rw [bytepad, align, ite_eq_left h]
  · intro t
    rw [bytepad, hd, List.append_assoc, List.take_left]

end QRCS.SP800185
