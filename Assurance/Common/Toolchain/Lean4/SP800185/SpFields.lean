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

import SpKmac

/-!
QSA-LEAN-11. Field recovery and the exact byte-count restrictions used
in the QSC 32-bit and 64-bit profiles. These are transcript properties.
-/

set_option autoImplicit false
namespace QRCS.SP800185
open QRCS.SCB QRCS.Keccak

private theorem cancel_bytes (h x y : Bytes) (he : h ++ x = h ++ y) : x = y := by
  have eq := congrArg (fun b : Bytes => b.drop h.length) he
  change (h ++ x).drop h.length = (h ++ y).drop h.length at eq
  rw [List.drop_left, List.drop_left] at eq
  exact eq

private theorem padded_eq (r : Nat) (hr : 0 < r) (x y : Bytes)
    (he : bytepad r x = bytepad r y) : ∃ a b : Bytes, x ++ a = y ++ b := by
  have ax := (bytePadding r x hr).2.2.2.1
  have ay := (bytePadding r y hr).2.2.2.1
  rw [ax, ay, List.append_assoc, List.append_assoc] at he
  exact ⟨_, _, cancel_bytes (leftEncode r) _ _ he⟩

/-- Zero alignment cannot conflate two function/customization pairs or two
key blocks within the representable length domain at a common rate. -/
theorem fieldBinding :
    ∀ (r : Nat) (a b c d : Bytes), 0 < r →
      a.length * 8 < 2^64 → b.length * 8 < 2^64 →
      c.length * 8 < 2^64 → d.length * 8 < 2^64 →
      (header r a b = header r c d → a = c ∧ b = d) ∧
      (keyBlock r a = keyBlock r c → a = c) := by
  intro r a b c d hr ha hb hc hd
  constructor
  · intro h
    obtain ⟨u, v, he⟩ := padded_eq r hr (encodeString a ++ encodeString b)
      (encodeString c ++ encodeString d) h
    have fields := stringFraming.2.2 a b c d u v ha hb hc hd he
    exact ⟨fields.1, fields.2.1⟩
  · intro h
    obtain ⟨u, v, he⟩ := padded_eq r hr (encodeString a) (encodeString c) h
    exact (stringFraming.2.1 a c u v ha hc he).1

/-- Decode the complete fixed-output message and requested size, and separate
a positive fixed-output request from every XOF body with the same key. -/
theorem lengthBinding :
    ∀ (r : Nat) (key x y : Bytes) (n m : Nat), n * 8 < 2^64 → m * 8 < 2^64 →
      splitRight (macBody r key x (n * 8)) = (keyBlock r key ++ x, n * 8) ∧
      (macBody r key x (n * 8) = macBody r key y (m * 8) ↔ x = y ∧ n = m) ∧
      (0 < n → macBody r key x (n * 8) ≠ macBody r key y 0) := by
  intro r key x y n m hn hm
  have hx := splitRight_ok (n * 8) (keyBlock r key ++ x) hn
  refine ⟨hx, ?_, ?_⟩
  · constructor
    · intro h
      have parsed := congrArg splitRight h
      unfold macBody at parsed
      rw [hx, splitRight_ok _ _ hm] at parsed
      have count : n * 8 = m * 8 := congrArg Prod.snd parsed
      exact ⟨cancel_bytes (keyBlock r key) x y (congrArg Prod.fst parsed), by omega⟩
    · rintro ⟨rfl, rfl⟩
      rfl
  · intro pos h
    have parsed := congrArg splitRight h
    unfold macBody at parsed
    rw [hx, splitRight_ok 0 _ (by decide)] at parsed
    have count : n * 8 = 0 := congrArg Prod.snd parsed
    omega

/-- Encoded fields are measured in bits. The guard is sharp and the
right-encoding temporary fits sizeof(size_t) + 1 on each selected host. -/
theorem hostBounds :
    ∀ (w : Host) (n : Nat),
      (n ≤ limit w / 8 ↔ n * 8 ≤ limit w) ∧
      (limit w / 8 + 1) * 8 > limit w ∧
      (n ≤ limit w / 8 → n * 8 < 2^64 ∧
        2 ≤ (rightEncode (n * 8)).length ∧
        (rightEncode (n * 8)).length ≤ (match w with | .w32 => 5 | .w64 => 9)) := by
  intro w n
  refine ⟨info_guard w n, by cases w <;> decide, ?_⟩
  intro h
  have bound := (info_guard w n).mp h
  have cap : limit w < 2^64 := by cases w <;> decide
  have small : n * 8 < 2^64 := by omega
  obtain ⟨k, ds, _, enc, hw, lo, hi, _, _, minimal⟩ := integerEncoding.1 _ small
  rw [enc, List.length_append, List.length_cons, List.length_nil]
  refine ⟨small, by omega, ?_⟩
  cases w with
  | w32 =>
    have bw : n * 8 < 256^4 := by
      change n * 8 ≤ 4294967295 at bound
      omega
    have := minimal 4 (by decide) bw
    change ds.length + 1 ≤ 5
    omega
  | w64 =>
    change ds.length + 1 ≤ 9
    omega

/-- The right encoding takes at most nine bytes. If it reaches the boundary,
fill the remaining space and carry the rest to offset zero of a new block. -/
theorem trailerSplit :
    ∀ (p : XofMode) (pos bits : Nat), pos < xofRate p → bits < 2^64 →
      let t := rightEncode bits
      let r := xofRate p
      t.length ≤ 9 ∧
      t.take (r - pos) ++ t.drop (r - pos) = t ∧
      (pos + t.length < r →
        t.drop (r - pos) = [] ∧ (pos + t.length) % r = pos + t.length) ∧
      (r ≤ pos + t.length →
        (t.take (r - pos)).length = r - pos ∧
        (t.drop (r - pos)).length < r ∧
        (pos + t.length) % r = (t.drop (r - pos)).length) ∧
      (pos + t.length = r → t.drop (r - pos) = [] ∧ (pos + t.length) % r = 0) := by
  intro p pos bits hp hb
  let r := xofRate p
  let t := rightEncode bits
  have hr : 9 < r := by unfold r; cases p <;> decide
  have ht : t.length ≤ 9 := by
    obtain ⟨k, ds, _, enc, hw, _, hi, _⟩ := integerEncoding.1 _ hb
    unfold t
    rw [enc, List.length_append, List.length_cons, List.length_nil]
    omega
  change pos < r at hp
  refine ⟨ht, List.take_append_drop _ _, ?_, ?_, ?_⟩
  · intro h
    change pos + t.length < r at h
    refine ⟨?_, Nat.mod_eq_of_lt h⟩
    rw [← List.length_eq_zero_iff, List.length_drop]
    exact (show t.length - (r - pos) = 0 by omega)
  · intro h
    change r ≤ pos + t.length at h
    have remLt : t.length - (r - pos) < r := by omega
    have total : pos + t.length = r + (t.length - (r - pos)) := by omega
    refine ⟨?_, ?_, ?_⟩
    · rw [List.length_take, Nat.min_eq_left (show r - pos ≤ t.length by omega)]
    · rw [List.length_drop]
      exact remLt
    · change (pos + t.length) % r = (t.drop (r - pos)).length
      rw [List.length_drop, total, Nat.add_mod, Nat.mod_self, Nat.zero_add, Nat.mod_mod,
        Nat.mod_eq_of_lt remLt]
  · intro h
    change pos + t.length = r at h
    constructor
    · rw [← List.length_eq_zero_iff, List.length_drop]
      exact (show t.length - (r - pos) = 0 by omega)
    · change (pos + t.length) % r = 0
      rw [h, Nat.mod_self]

end QRCS.SP800185
