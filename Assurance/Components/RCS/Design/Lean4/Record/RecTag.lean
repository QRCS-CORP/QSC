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

import KeyProfile

/-! RCS-04. Full-tag comparison and the byte boundary at a checkpoint. -/

set_option autoImplicit false
namespace QRCS.RCS.Record
open QRCS.RCS.Model QRCS.RCS.Derivation

/-- Byte accumulator of qsc_intutils_verify. The two ranges supplied by the
caller have equal length. Every pair is visited even when d is nonzero. -/
def compareBytes (d : Byte) : List Byte → List Byte → Byte
  | [], [] => d
  | x :: xs, y :: ys => compareBytes (d ||| (x ^^^ y)) xs ys
  | _, _ => 1

/-- No later comparison can clear a bit from the running difference. -/
theorem compare_zero (d : Byte) (xs ys : List Byte) :
    compareBytes d xs ys = 0 ↔ d = 0 ∧ xs = ys := by
  induction xs generalizing d ys with
  | nil => cases ys <;> simp [compareBytes]
  | cons x xs ih =>
    cases ys with
    | nil => simp [compareBytes]
    | cons y ys =>
      rw [compareBytes, ih]
      change ((d ||| (x ^^^ y)) = 0#8 ∧ xs = ys) ↔ _
      rw [BitVec.or_eq_zero_iff, BitVec.xor_eq_zero_iff,
        List.cons.injEq, and_assoc]
      rfl

/-- The list widths express the API contract for readable, full tags. -/
def tagOK (p : Profile) (expected supplied : List Byte) : Bool :=
  decide (expected.length = tagBytes p ∧ supplied.length = tagBytes p ∧
    compareBytes 0 expected supplied = 0)

theorem tagOK_full (p : Profile) (expected supplied : List Byte)
    (he : expected.length = tagBytes p) (hs : supplied.length = tagBytes p) :
    tagOK p expected supplied = decide (compareBytes 0 expected supplied = 0) := by
  simp [tagOK, he, hs]

theorem tagOK_iff (p : Profile) (expected supplied : List Byte)
    (h : expected.length = tagBytes p) :
    tagOK p expected supplied = true ↔ supplied = expected := by
  rw [tagOK, decide_eq_true_iff, compare_zero]
  exact ⟨fun a => a.2.2.2.symm, by rintro rfl; exact ⟨h, h, rfl, rfl⟩⟩

theorem tagOK_false (p : Profile) (expected supplied : List Byte)
    (h : expected.length = tagBytes p) :
    tagOK p expected supplied = false ↔ supplied ≠ expected := by
  rw [← Bool.not_eq_true, tagOK_iff p expected supplied h]

/-- A distinct tag of the same width exists for every valid tag. -/
theorem different_tag (p : Profile) (expected : List Byte)
    (h : expected.length = tagBytes p) :
    ∃ bad : List Byte, bad.length = tagBytes p ∧ bad ≠ expected := by
  cases expected with
  | nil => cases p <;> contradiction
  | cons b bs =>
    by_cases hb : b = 0
    · exact ⟨1 :: bs, h, by simp [hb]⟩
    · exact ⟨0 :: bs, h, fun eq => hb (List.cons.inj eq).1.symm⟩

/-- Split the final call's wire bytes at its public payload length. -/
def splitTag (n : Nat) (wire : List Byte) : List Byte × List Byte :=
  (wire.take n, wire.drop n)

theorem split_tag (cipher tag : List Byte) :
    splitTag cipher.length (cipher ++ tag) = (cipher, tag) := by
  simp [splitTag]

/-- The comparison reads exactly the suffix beginning at the payload offset. -/
theorem split_verify (p : Profile) (expected cipher supplied : List Byte)
    (h : expected.length = tagBytes p) :
    (splitTag cipher.length (cipher ++ supplied)).1 = cipher ∧
      (tagOK p expected (splitTag cipher.length (cipher ++ supplied)).2 = true ↔
        supplied = expected) := by
  rw [split_tag]
  exact ⟨rfl, tagOK_iff p expected supplied h⟩

/-- A known payload length determines both pieces of a final delivery. -/
theorem wire_injective (xs ys tag other : List Byte) (h : xs.length = ys.length) :
    xs ++ tag = ys ++ other ↔ xs = ys ∧ tag = other := by
  constructor
  · intro eq
    have pair := congrArg (splitTag xs.length) eq
    rw [split_tag, h, split_tag, Prod.mk.injEq] at pair
    exact pair
  · rintro ⟨rfl, rfl⟩
    rfl

end QRCS.RCS.Record
