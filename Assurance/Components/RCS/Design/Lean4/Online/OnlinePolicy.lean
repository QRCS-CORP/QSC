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

import OnlineAudit

/-! RCS-06. Checkpoint identity, sender progression and replay exclusion. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Online
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

/-- A repeated start would have to extend the previous ciphertext history.
Empty chunks also strictly increase the call position. -/
theorem sender_progress (s : Book) (h : History) (x : Bytes) (q : Bool)
    (tip : atTip s h) :
    (s.sent h.nonce).length < ((afterIssue s h x q).sent h.nonce).length ∧
    (afterIssue s h x q).sent h.nonce = h.calls ++ [Event.chunk x q] := by
  obtain ⟨aa,eq⟩ := tip
  simp only [afterIssue, Function.update_self, extend, eq, List.length_append,
    List.length_cons, List.length_nil, and_true]
  omega

theorem closed_forever (s : Book) (h g : History) (eq : h.nonce = g.nonce) :
    ¬authorized (afterCheck s h) g := by
  intro a
  exact a.1 (by simp [afterCheck, eq])

/-- At one agreed session and call position, equal authenticated bytes
identify the complete history, including all earlier checkpoint boundaries. -/
theorem same_slot (p : Profile) (d : Rules) (i j : History)
    (hi : Checkpoint p d i) (hj : Checkpoint p d j)
    (hn : i.nonce = j.nonce) (len : i.calls.length = j.calls.length) :
    transcript ⟨i.nonce,0⟩ i.calls = transcript ⟨j.nonce,0⟩ j.calls ↔ i = j := by
  have sched (k : History) (a : Checkpoint p d k) :
      (k.calls.map shape).IsPrefix (d.schedule k.nonce) := by
    obtain ⟨h,x,rfl,legal⟩ := a
    simpa only [extend, List.map_append, List.map_cons, List.map_nil, shape] using legal.2.1
  have u := sched i hi
  have v := sched j hj
  rw [hn] at u
  have sh : i.calls.map shape = j.calls.map shape := by
    obtain ⟨xs, ex⟩ := u
    obtain ⟨ys, ey⟩ := v
    exact (List.append_inj (ex.trans ey.symm) (by simp only [List.length_map,len])).1
  constructor
  · intro ht
    rw [hn] at ht
    have same := transcript_injective _ _ _ sh ht
    cases i
    cases j
    simp_all only
  · rintro rfl
    rfl

/-- An ordinary comparison without consulting the replay set. -/
def matchesTag {L : ℕ} {p : Profile} (F : Table L p) : Audit (Node L) (Tag p) → Prop
  | .stop => False
  | .issue i next => matchesTag F (next (F i))
  | .guess i t reject => F i = t ∨ matchesTag F reject

theorem no_filtered_match {L : ℕ} {p : Profile} (F : Table L p)
    (d : Rules) (h v bytes : ℕ) (seen : List (Node L)) (a : Audit (Node L) (Tag p))
    (ok : Budget (p := p) d h v bytes (seen.map Subtype.val) a) :
    hit F seen a ↔ matchesTag F a := by
  induction a generalizing seen h v bytes with
  | stop => rfl
  | issue i next ih =>
    rw [Budget] at ok
    exact ih (F i) _ _ _ (i :: seen) (ok.2.2.2 (F i))
  | guess i t reject ih =>
    rw [Budget] at ok
    have fresh : i ∉ seen := fun mem => ok.2.2.1 (List.mem_map_of_mem mem)
    rw [hit, matchesTag, and_iff_right fresh, ih _ _ _ seen ok.2.2.2.2]

theorem verification_exact {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Table L p)
    (b : Bool) (d : Rules) (w : Fuel) (a : Tree p)
    (bound : w.bytes ≤ L) (ok : Admitted p d w initial a) :
    accepted P F b [] a ↔ matchesTag F (onlineTest L P b a) := by
  rw [online_same]
  exact no_filtered_match F d w.issues w.checks w.bytes [] _
    (online_budget L P b d w initial a _ bound le_rfl ok)

end
end QRCS.RCS.Online
