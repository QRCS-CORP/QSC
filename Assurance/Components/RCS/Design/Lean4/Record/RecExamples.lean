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

import RecStep

/-! RCS-04. Concrete histories with arbitrary keyed lanes and both peer configurations. -/

set_option autoImplicit false
namespace QRCS.RCS.Record
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter

def sampleStart (s : Lanes) : Context := ⟨⟨0, 0⟩, ⟨s, []⟩⟩

private theorem sample_live (k : Suite) (s : Lanes) : Live k (sampleStart s) :=
  ⟨by simp only [sampleStart]; decide, by simp only [sampleStart]; decide, (profile_bounds k.p).1⟩

private theorem one_allowed (k : Suite) (a : Peer) (z : Context) (x : Byte) (q : Bool)
    (valid : Live k z) (hn : z.cur.nonce ≤ 1) (ht : z.cur.total ≤ 1) :
    allowed k a z (.chunk [x] q) = true := by
  rw [allowed, check_iff _ _ _ valid.1, Permitted, ← state_iff, (initialized_ok _ _ _).2]
  have tag : tagBytes k.p ≤ 64 := by cases k.p <;> decide
  have size : 1000 ≤ sizeMax a.host := by cases a.host <;> decide
  refine ⟨(initialized_ok _ _ _).1, valid.2.2, ?_, ?_, ?_⟩
  · change z.cur.total + 1 ≤ 2^64 - 42
    omega
  · simp only [space, initialized, List.length_cons, List.length_nil]
    split <;> omega
  · simp only [charge_ceil, List.length_cons, List.length_nil]
    omega

private theorem first_allowed (k : Suite) (a : Peer) (s : Lanes) (q : Bool) :
    allowed k a (sampleStart s) (.chunk [1] q) = true :=
  one_allowed k a _ 1 q (sample_live k s) (Nat.zero_le _) (Nat.zero_le _)

private theorem first_next (k : Suite) (a : Peer) (s : Lanes) (q : Bool) :
    let z := sampleStart s
    let w := protect k a z (.chunk [1] q)
    Live k (move k z w.event) ∧ (move k z w.event).cur = ⟨1, 1⟩ := by
  refine ⟨live_move k a _ _ (sample_live k s) ?_, ?_⟩
  · simp only [protect, same_check, first_allowed]
  · simp only [move, protect, transform, stepCursor, advance, crypt_length]
    rfl

/-- The first successful call returns one plaintext byte to quarantine. A full-width
but unequal tag on the next admitted call discards it and leaves the current output intact. -/
def FailedHistory (k : Suite) (a b : Peer) (s : Lanes) (old : List Byte) : Prop :=
  let z := sampleStart s
  let x := Event.chunk [1] false
  let w := protect k a z x
  let z₁ := move k z w.event
  let r := receive k b z w
  send k a z x = some (w, z₁) ∧ r = .ok x z₁ ∧
    deliver [] r = ([], [1]) ∧ allowed k b z₁ (.chunk [2] true) = true ∧
    ∃ bad : List Byte, bad.length = tagBytes k.p ∧ bad ≠ expectedCode k z₁ [2] ∧
      let fail := receive k b z₁ ⟨.chunk [2] true, bad⟩
      fail = .disposed ∧ written old fail = old ∧ deliver (deliver [] r).2 fail = ([], [])

theorem failed_history (k : Suite) (a b : Peer) (s : Lanes) (old : List Byte) :
    FailedHistory k a b s old := by
  obtain ⟨sent, got⟩ := pair_step k a b _ _ (first_allowed k a s false) (first_allowed k b s false)
  obtain ⟨valid, cur⟩ := first_next k a s false
  have ok := one_allowed k b _ 2 true valid (by rw [cur]; exact Nat.le_refl _)
    (by rw [cur]; exact Nat.le_refl _)
  let z₁ := move k (sampleStart s) (protect k a (sampleStart s) (.chunk [1] false)).event
  obtain ⟨bad, width, ne⟩ := different_tag _ _ (code_length k z₁ [2])
  exact ⟨sent, got, by rw [got]; rfl, ok, bad, width, ne, mismatch k b z₁ [2] bad old _ ok ne⟩

private theorem kept (k : Suite) (a : Peer) (z : Context) (plain : List Byte)
    (hz : Live k z) :
    let w := protect k a z (.chunk plain true)
    let t := retained k.p k.perm (absorb k z w.event)
    w.code = tagPrefix k.p t ∧ (move k z w.event).mac = ⟨t, []⟩ := by
  let y := transform k a z.cur (.chunk plain true)
  have valid : (absorb k z y).buf.length < rate k.p := by
    rw [absorb_frame]
    exact feed_valid _ _ _ _ hz.2.2
  have eq : stamp k z y = (tagPrefix k.p (retained k.p k.perm (absorb k z y)),
      ⟨retained k.p k.perm (absorb k z y), []⟩) := by
    rw [stamp, ite_eq_left (show finalCall y = true from rfl)]
    exact (finish_exact _ _ _ valid).1
  exact ⟨congrArg Prod.fst eq, congrArg Prod.snd eq⟩

private theorem empty_allowed (k : Suite) (a : Peer) (z : Context) (valid : Live k z) :
    allowed k a z (.chunk [] true) = true := by
  rw [allowed, List.length_nil, empty_iff _ _ _ _ valid.1, (initialized_ok _ _ _).2]
  exact ⟨(initialized_ok _ _ _).1, valid.2.2, valid.2.1⟩

/-- Two honest checkpoints. The second absorbs the counter and length even with an
empty payload. It starts from the first squeeze lanes with an empty pending buffer. -/
def SuccessiveHistory (k : Suite) (a b : Peer) (s : Lanes) : Prop :=
  let z := sampleStart s
  let x := Event.chunk [1] true
  let w := protect k a z x
  let z₁ := move k z w.event
  let t := retained k.p k.perm (absorb k z w.event)
  let y := Event.chunk [] true
  let v := protect k a z₁ y
  let z₂ := move k z₁ v.event
  let u := retained k.p k.perm (absorb k z₁ v.event)
  send k a z x = some (w, z₁) ∧ receive k b z w = .ok x z₁ ∧
    deliver [] (receive k b z w) = ([1], []) ∧ z₁.cur = ⟨1, 1⟩ ∧
    (w.code = tagPrefix k.p t ∧ z₁.mac = ⟨t, []⟩) ∧
    send k a z₁ y = some (v, z₂) ∧ receive k b z₁ v = .ok y z₂ ∧
    deliver [] (receive k b z₁ v) = ([], []) ∧ z₂.cur = z₁.cur ∧
    v.code = tagPrefix k.p u ∧ z₂.mac = ⟨u, []⟩

theorem successive_history (k : Suite) (a b : Peer) (s : Lanes) :
    SuccessiveHistory k a b s := by
  obtain ⟨sent, got⟩ := pair_step k a b _ _ (first_allowed k a s true) (first_allowed k b s true)
  obtain ⟨valid, cur⟩ := first_next k a s true
  obtain ⟨next, done⟩ := pair_step k a b _ _ (empty_allowed k a _ valid) (empty_allowed k b _ valid)
  refine ⟨sent, got, by rw [got]; rfl, cur, kept k a _ [1] (sample_live k s),
    next, done, by rw [done]; rfl, ?_, kept k a _ [] valid⟩
  simp only [move, protect, transform, stepCursor, advance, crypt_length, List.length_nil,
    (charge_zero 0).mpr rfl, Nat.add_zero]

/-- A one-byte request at the last representable counter fails before verification.
The context and current output survive. This caller drops the quarantine. -/
def ExhaustedHistory (k : Suite) (b : Peer) (s : Lanes) (old held : List Byte) : Prop :=
  let z : Context := ⟨⟨2^256 - 1, 0⟩, ⟨s, []⟩⟩
  let r := receive k b z ⟨.chunk [1] false, []⟩
  Live k z ∧ allowed k b z (.chunk [1] false) = false ∧
    r = .denied z ∧ written old r = old ∧ deliver held r = ([], []) ∧
    send k b z (.chunk [1] false) = none

theorem exhausted_history (k : Suite) (b : Peer) (s : Lanes) (old held : List Byte) :
    ExhaustedHistory k b s old held := by
  let z : Context := ⟨⟨2^256 - 1, 0⟩, ⟨s, []⟩⟩
  have hz : Live k z := ⟨by change 2^256 - 1 < 2^256; decide,
    by change 0 ≤ 2^64 - 42; decide, (profile_bounds k.p).1⟩
  have h : allowed k b z (.chunk [1] false) = false := by
    rw [allowed, rejection_iff _ _ _ hz.1]
    exact .inr (.inr (.inr (.inr (by change 2^256 ≤ 2^256 - 1 + charge 1; decide))))
  exact ⟨hz, h, early_reject k b z [1] [] old held false h⟩

end QRCS.RCS.Record
