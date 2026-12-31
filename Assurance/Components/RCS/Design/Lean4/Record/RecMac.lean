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

/-! RCS-04. Byte-oriented KMAC absorption, final squeeze and retained state.
The argument f represents the common 24-round permutation in byte order. -/

set_option autoImplicit false
namespace QRCS.RCS.Record
open QRCS.RCS.Model QRCS.RCS.Derivation

abbrev Lanes := Fin 200 → Byte
abbrev Perm := Lanes → Lanes

/-- Only the occupied prefix of the pending buffer is observable. -/
structure Mac where
  lanes : Lanes
  buf : List Byte

/-- XOR a rate block into the state, leaving the capacity unchanged, then permute. -/
def mixBlock (f : Perm) (s : Lanes) (block : List Byte) : Lanes :=
  f (fun i => s i ^^^ block[i.val]?.getD 0)

/-- Absorb each completed block immediately. -/
def feed (p : Profile) (f : Perm) (m : Mac) : List Byte → Mac
  | [] => m
  | b :: bs =>
    let a := m.buf ++ [b]
    if a.length = rate p then feed p f ⟨mixBlock f m.lanes a, []⟩ bs
    else feed p f ⟨m.lanes, a⟩ bs

theorem feed_append (p : Profile) (f : Perm) (m : Mac) (xs ys : List Byte) :
    feed p f m (xs ++ ys) = feed p f (feed p f m xs) ys := by
  induction xs generalizing m with
  | nil => rfl
  | cons b bs ih =>
    simp only [List.cons_append, feed]
    split <;> exact ih _

theorem feed_valid (p : Profile) (f : Perm) (m : Mac) (xs : List Byte)
    (h : m.buf.length < rate p) : (feed p f m xs).buf.length < rate p := by
  induction xs generalizing m with
  | nil => exact h
  | cons b bs ih =>
    rw [feed]
    dsimp only
    split
    · exact ih _ (profile_bounds p).1
    · apply ih
      simp only [List.length_append, List.length_cons, List.length_nil] at *
      omega

/-- The bit length is 256 or 512, encoded big endian followed by its width. -/
def rightBits (p : Profile) : List Byte :=
  [BitVec.ofNat 8 (tagBytes p * 8 / 256), BitVec.ofNat 8 (tagBytes p * 8 % 256), 2]

/-- KMAC domain 0x04 and the last bit 0x80 share a byte if only one slot remains. -/
def lastBlock (p : Profile) (xs : List Byte) : List Byte :=
  if xs.length + 1 = rate p then xs ++ [0x84]
  else xs ++ [0x04] ++ List.replicate (rate p - xs.length - 2) 0 ++ [0x80]

/-- Full tag prefix in little-endian lane order. -/
def tagPrefix (p : Profile) (s : Lanes) : List Byte :=
  (List.ofFn s).take (tagBytes p)

/-- A single squeeze suffices for all four profiles. Its state survives finalization. -/
def finish (p : Profile) (f : Perm) (m : Mac) : List Byte × Mac :=
  let a := feed p f m (rightBits p)
  let s := mixBlock f a.lanes (lastBlock p a.buf)
  (tagPrefix p s, ⟨s, []⟩)

theorem finish_length (p : Profile) (f : Perm) (m : Mac) :
    (finish p f m).1.length = tagBytes p := by
  have b : tagBytes p ≤ 200 := by cases p <;> decide
  simp only [finish, tagPrefix, List.length_take, List.length_ofFn, Nat.min_eq_left b]

theorem finish_buf (p : Profile) (f : Perm) (m : Mac) :
    (finish p f m).2.buf = [] := by rfl

end QRCS.RCS.Record
