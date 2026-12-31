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
import KeySqueeze

/-! RCS-02. The last schedule squeeze and the next KMAC squeeze use one stream. -/

set_option autoImplicit false
namespace QRCS.RCS.Derivation
open QRCS.RCS.Model

/-- Temporary round-key bytes, first KMAC position, copied KMAC bytes
and the cursor immediately after the extra whole squeeze. -/
structure Material where
  roundData : List Byte
  macStart : Nat
  macKey : List Byte
  afterMac : Nat

/-- Run the byte-copy loop from zero and then perform one additional squeeze.
The KMAC start comes from the loop count, not a precomputed slice offset. -/
def derive (p : Profile) (s : Stream) : Material :=
  let tmp := copyLoop s (rate p) (profile_bounds p).1 0 (expanded p)
  let cursor := tmp.count * rate p
  let next := segment s cursor (rate p)
  ⟨tmp.data, cursor, next.take (macBytes p), cursor + rate p⟩

/-- The independent reference requests just enough material for the two slices. -/
def referenceBytes (p : Profile) (s : Stream) : List Byte :=
  segment s 0 (macOffset p + macBytes p)

/-- Relate the operational cursor and the two byte strings to exact slices. -/
theorem derive_eq (p : Profile) (s : Stream) :
    derive p s = ⟨segment s 0 (expanded p), macOffset p,
      segment s (macOffset p) (macBytes p), macOffset p + rate p⟩ := by
  unfold derive
  dsimp only
  rw [(copy_invariant _ _ _ _ _).1, copy_count, copy_prefix _ _ _ _ (profile_bounds p).2.1]
  rfl

theorem reference_slices (p : Profile) (s : Stream) :
    (derive p s).roundData = (referenceBytes p s).take (expanded p) ∧
    (derive p s).macKey = (referenceBytes p s).drop (macOffset p) := by
  have h := (profile_bounds p).2.2.1
  rw [derive_eq, referenceBytes]
  dsimp only
  constructor
  · exact (copy_prefix _ _ _ _ (by omega)).symm
  · rw [← join_segments, Nat.zero_add]
    have len := segment_length s 0 (macOffset p)
    exact (List.drop_left' len).symm

theorem derive_lengths (p : Profile) (s : Stream) :
    (derive p s).roundData.length = expanded p ∧
    (derive p s).macStart = macOffset p ∧
    (derive p s).macKey.length = macBytes p ∧
    (derive p s).afterMac = macOffset p + rate p := by
  rw [derive_eq]
  exact ⟨segment_length _ _ _, rfl, segment_length _ _ _, rfl⟩

/-- All schedule bytes start at zero and are contiguous, including the last byte. -/
theorem read_schedule (p : Profile) (s : Stream) (i : Nat) (hi : i < expanded p) :
    (derive p s).roundData[i]? = some (s i) := by
  rw [derive_eq]
  simpa only [Nat.zero_add] using segment_read s 0 (expanded p) i hi

/-- Exactly the prefix of the next complete block is copied into the KMAC key. -/
theorem read_mac (p : Profile) (s : Stream) (j : Nat) (hj : j < macBytes p) :
    (derive p s).macKey[j]? = some (s (macOffset p + j)) := by
  rw [derive_eq]
  exact segment_read _ _ _ _ hj

/-- Nonoverlap of stream positions, including both ends of each interval. -/
theorem separated (p : Profile) (i j : Nat) (hi : i < expanded p) (hj : j < macBytes p) :
    i < macOffset p + j ∧ macOffset p + j < macOffset p + rate p := by
  obtain ⟨_, hm, he, _⟩ := profile_bounds p
  omega

/-- Changing only unused stream bytes leaves both keys unchanged. The premise
requires equality at used positions only, not at the discarded suffixes. -/
theorem unused_irrelevant (p : Profile) (s t : Stream)
    (hr : ∀ i < expanded p, s i = t i)
    (hm : ∀ j < macBytes p, s (macOffset p + j) = t (macOffset p + j)) :
    derive p s = derive p t := by
  have hr' : segment s 0 (expanded p) = segment t 0 (expanded p) := by
    apply congrArg List.ofFn
    funext i
    simp only [Nat.zero_add]
    exact hr i i.isLt
  have hm' : segment s (macOffset p) (macBytes p) = segment t (macOffset p) (macBytes p) := by
    apply congrArg List.ofFn
    funext j
    exact hm j j.isLt
  rw [derive_eq, derive_eq, hr', hm']

end QRCS.RCS.Derivation
