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

import RecFrame

/-! RCS-04. Decode a framed KMAC input using the public schedule and initial cursor. -/

set_option autoImplicit false
namespace QRCS.RCS.Record
open QRCS.RCS.Model QRCS.RCS.Counter

/-- The variable field starts immediately for AAD and after the 32-byte nonce for a chunk. -/
def extractField (s : Shape) (xs : List Byte) : Event :=
  match s with
  | .aad n => .aad (xs.take n)
  | .chunk n f => .chunk ((xs.drop 32).take n) f

/-- Require an exact field width and an exact frame prefix, checking the AAD length,
counter and checkpoint suffix whenever present. Reject any bytes left after the last call. -/
def parseTranscript (c : Cursor) (schedule : List Shape) (xs : List Byte) : Option (List Event) :=
  match schedule with
  | [] => if xs = [] then some [] else none
  | s :: ss =>
    let e := extractField s xs
    let rest := xs.drop (frame c e).length
    if shape e = s ∧ frame c e ++ rest = xs then
      (parseTranscript (stepCursor c e) ss rest).map (e :: ·)
    else none

theorem extract_frame (c : Cursor) (e : Event) (rest : List Byte) :
    extractField (shape e) (frame c e ++ rest) = e := by
  cases e with
  | aad b =>
    cases b with
    | nil => simp [shape, frame, extractField]
    | cons x xs =>
      simp only [shape, frame, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte,
        extractField, List.append_assoc, List.take_left]
  | chunk b f =>
    have drop (ys : List Byte) : (little 32 c.nonce ++ ys).drop 32 = ys := by
      simpa only [little_length] using @List.drop_left Byte (little 32 c.nonce) ys
    simp only [shape, frame, extractField, List.append_assoc, drop, List.take_left]

theorem parse_transcript (c : Cursor) (es : List Event) :
    parseTranscript c (es.map shape) (transcript c es) = some es := by
  induction es generalizing c with
  | nil => simp [transcript, parseTranscript]
  | cons e es ih =>
    simp only [List.map_cons, transcript, parseTranscript, extract_frame, List.drop_left,
      and_self, ↓reduceIte, ih, Option.map_some]

/-- A successful parse certifies the supplied schedule and every input byte. -/
theorem parse_sound (c : Cursor) (schedule : List Shape) (xs : List Byte) (es : List Event)
    (ok : parseTranscript c schedule xs = some es) :
    es.map shape = schedule ∧ transcript c es = xs := by
  induction schedule generalizing c xs es with
  | nil =>
    simp only [parseTranscript] at ok
    split at ok
    · rename_i empty
      cases ok
      exact ⟨rfl, empty.symm⟩
    · contradiction
  | cons s ss ih =>
    simp only [parseTranscript] at ok
    split at ok
    · rename_i expected
      obtain ⟨tail, accepted, rfl⟩ := Option.map_eq_some_iff.mp ok
      obtain ⟨hs, ht⟩ := ih _ _ _ accepted
      exact ⟨by rw [List.map_cons, expected.1, hs], by rw [transcript, ht, expected.2]⟩
    · contradiction

theorem parse_iff (c : Cursor) (schedule : List Shape) (xs : List Byte) (es : List Event) :
    parseTranscript c schedule xs = some es ↔ es.map shape = schedule ∧ transcript c es = xs := by
  refine ⟨parse_sound c schedule xs es, ?_⟩
  rintro ⟨rfl, rfl⟩
  exact parse_transcript c es

/-- No boundary information is inferred across different public schedules. -/
theorem transcript_injective (c : Cursor) (es fs : List Event) (hs : es.map shape = fs.map shape)
    (ht : transcript c es = transcript c fs) : es = fs := by
  have h := parse_transcript c es
  rw [hs, ht, parse_transcript] at h
  exact (Option.some.inj h).symm

end QRCS.RCS.Record
