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

import RcsByte

/-! RCS-02. Squeeze one full rate block at a time, copying only the required prefix. -/

set_option autoImplicit false
namespace QRCS.RCS.Derivation
open QRCS.RCS.Model

/-- An arbitrary byte stream from one initialized cSHAKE instance. -/
abbrev Stream := Nat → Byte

/-- The mathematical slice beginning at byte pos and containing n bytes. -/
def segment (s : Stream) (pos n : Nat) : List Byte :=
  List.ofFn fun i : Fin n => s (pos + i.val)

theorem segment_length (s : Stream) (pos n : Nat) : (segment s pos n).length = n := by
  exact List.length_ofFn

theorem segment_read (s : Stream) (pos n i : Nat) (hi : i < n) :
    (segment s pos n)[i]? = some (s (pos + i)) := by
  rw [List.getElem?_eq_getElem (by rw [segment_length]; exact hi)]
  simp only [segment, List.getElem_ofFn]

theorem copy_prefix (s : Stream) (pos r n : Nat) (hn : n ≤ r) :
    (segment s pos r).take n = segment s pos n := by
  apply List.ext_getElem
  · rw [List.length_take, segment_length, segment_length, Nat.min_eq_left hn]
  · intro i _ _
    simp only [List.getElem_take, segment, List.getElem_ofFn]

theorem join_segments (s : Stream) (pos a b : Nat) :
    segment s pos a ++ segment s (pos + a) b = segment s pos (a + b) := by
  apply List.ext_getElem
  · rw [List.length_append, segment_length, segment_length, segment_length]
  · intro i _ _
    by_cases h : i < (segment s pos a).length
    · rw [List.getElem_append_left h]
      simp only [segment, List.getElem_ofFn]
    · rw [List.getElem_append_right (Nat.le_of_not_lt h)]
      rw [segment_length] at h
      simp only [segment, List.getElem_ofFn, List.length_ofFn]
      congr 1
      omega

/-- The temporary schedule bytes and the count of complete blocks squeezed. -/
structure CopyResult where
  data : List Byte
  count : Nat

/-- The next read starts at pos + r even after a short last copy. The
remaining byte count decreases by min(remaining, r), as in rcs_secure_expand. -/
def copyLoop (s : Stream) (r : Nat) (hr : 0 < r) (pos n : Nat) : CopyResult :=
  if n = 0 then ⟨[], 0⟩
  else
    let used := min n r
    let rest := copyLoop s r hr (pos + r) (n - used)
    ⟨(segment s pos r).take used ++ rest.data, rest.count + 1⟩
termination_by n
decreasing_by omega

/-- The cursor advances by the least whole number of blocks covering n.
Only used bytes enter the schedule. This is independent of stream values. -/
theorem copy_invariant (s : Stream) (r : Nat) (hr : 0 < r) (pos n : Nat) :
    (copyLoop s r hr pos n).data = segment s pos n ∧
    n ≤ (copyLoop s r hr pos n).count * r ∧
    (copyLoop s r hr pos n).count * r < n + r := by
  induction n using Nat.strongRecOn generalizing pos with
  | ind n ih =>
    rw [copyLoop]
    split
    · subst n
      simp [segment, hr]
    · dsimp only
      rw [copy_prefix _ _ _ _ (Nat.min_le_right _ _), Nat.succ_mul]
      by_cases small : n ≤ r
      · rw [Nat.min_eq_left small, Nat.sub_self, copyLoop, ite_eq_left rfl]
        simp only [List.append_nil, Nat.zero_mul, Nat.zero_add, true_and]
        omega
      · rw [Nat.min_eq_right (Nat.le_of_not_ge small)]
        obtain ⟨bytes, lo, hi⟩ := ih (n - r) (by omega) (pos + r)
        rw [bytes, join_segments, Nat.add_sub_of_le (by omega)]
        exact ⟨rfl, by omega, by omega⟩

theorem copy_count (s : Stream) (r : Nat) (hr : 0 < r) (pos n : Nat) :
    (copyLoop s r hr pos n).count = (n + r - 1) / r := by
  obtain ⟨_, lo, hi⟩ := copy_invariant s r hr pos n
  symm
  apply Nat.div_eq_of_lt_le
  · omega
  · rw [Nat.succ_mul]
    omega

end QRCS.RCS.Derivation
