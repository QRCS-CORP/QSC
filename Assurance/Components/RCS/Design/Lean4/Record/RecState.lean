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
import RecMac
import CtrRcs

/-! RCS-04. The live cursor and KMAC buffer are shared by the two directions.
The host width and round-key representation can be selected separately. -/

set_option autoImplicit false
namespace QRCS.RCS.Record
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter

structure Suite where
  p : Profile
  stream : Stream
  perm : Perm

structure Peer where
  host : Host
  vector : Bool

structure Context where
  cur : Cursor
  mac : Mac

/-- Begin at the keyed state after absorbing the RCS-02 MAC key with empty customization. -/
def start (k : Suite) (keyed : Profile → List Byte → Lanes) (nonce : Nat) : Context :=
  ⟨⟨nonce, 0⟩, ⟨keyed k.p (derive k.p k.stream).macKey, []⟩⟩

def Live (k : Suite) (z : Context) : Prop :=
  z.cur.nonce < 2^256 ∧ z.cur.total ≤ 2^64 - 42 ∧ z.mac.buf.length < rate k.p

theorem start_live (k : Suite) (keyed : Profile → List Byte → Lanes) (n : Nat)
    (h : n < 2^256) : Live k (start k keyed n) :=
  ⟨h, by change 0 ≤ 2^64 - 42; decide, (profile_bounds k.p).1⟩

/-- The entry position is obtained from the occupied buffer, even after a previous checkpoint. -/
def allowed (k : Suite) (a : Peer) (z : Context) : Event → Bool
  | .aad b => decide (b.length < 2^32)
  | .chunk b q => check (initialized a.host k.p a.vector) z.cur ⟨b.length, q, z.mac.buf.length⟩

def transform (k : Suite) (a : Peer) (c : Cursor) : Event → Event
  | .aad b => .aad b
  | .chunk b q => .chunk (crypt (pad k.p k.stream a.vector) c.nonce b) q

theorem same_shape (k : Suite) (a : Peer) (c : Cursor) (x : Event) :
    shape (transform k a c x) = shape x := by
  cases x <;> simp only [transform, shape, crypt_length]

theorem same_check (k : Suite) (a b : Peer) (z : Context) (x : Event) :
    allowed k b z (transform k a z.cur x) = allowed k b z x := by
  cases x <;> simp only [transform, allowed, crypt_length]

theorem reverse_transform (k : Suite) (a b : Peer) (c : Cursor) (x : Event) :
    transform k b c (transform k a c x) = x := by
  cases x with
  | aad => rfl
  | chunk body q =>
    simp only [transform, pad_agreement k.p k.stream b.vector a.vector, crypt_twice]

def finalCall : Event → Bool
  | .aad _ => false
  | .chunk _ q => q

/-- Actual update order with a separate KMAC call for each field. -/
def absorb (k : Suite) (z : Context) : Event → Mac
  | .aad b =>
    if b.isEmpty then z.mac
    else feed k.p k.perm (feed k.p k.perm z.mac b) (little 4 b.length)
  | .chunk b q =>
    let n := feed k.p k.perm z.mac (little 32 z.cur.nonce)
    let m := feed k.p k.perm n b
    if q then feed k.p k.perm m (suffix (stepCursor z.cur (.chunk b q))) else m

theorem absorb_frame (k : Suite) (z : Context) (x : Event) :
    absorb k z x = feed k.p k.perm z.mac (frame z.cur x) := by
  cases x with
  | aad b =>
    simp only [frame, absorb]
    split
    · rfl
    · rw [feed_append]
  | chunk b q => cases q <;> simp only [frame, absorb, feed_append, Bool.false_eq_true,
      ↓reduceIte, feed]

def stamp (k : Suite) (z : Context) (x : Event) : List Byte × Mac :=
  let m := absorb k z x
  if finalCall x then finish k.p k.perm m else ([], m)

def move (k : Suite) (z : Context) (x : Event) : Context :=
  ⟨stepCursor z.cur x, (stamp k z x).2⟩

/-- Independent replay uses complete authenticated frames and the scheduled squeezes. -/
def replayStep (k : Suite) (z : Context) (x : Event) : Context :=
  let m := feed k.p k.perm z.mac (frame z.cur x)
  ⟨stepCursor z.cur x, if finalCall x then (finish k.p k.perm m).2 else m⟩

theorem move_eq (k : Suite) (z : Context) (x : Event) :
    move k z x = replayStep k z x := by
  unfold move replayStep stamp
  rw [absorb_frame]
  cases finalCall x <;> rfl

theorem live_move (k : Suite) (a : Peer) (z : Context) (x : Event)
    (hz : Live k z) (h : allowed k a z x = true) : Live k (move k z x) := by
  rw [move_eq]
  have hbuf := feed_valid k.p k.perm z.mac (frame z.cur x) hz.2.2
  have hc : (stepCursor z.cur x).nonce < 2^256 ∧ (stepCursor z.cur x).total ≤ 2^64 - 42 := by
    cases x with
    | aad => exact ⟨hz.1, hz.2.1⟩
    | chunk b q =>
      have hp := (check_iff (initialized a.host k.p a.vector) z.cur
        ⟨b.length, q, z.mac.buf.length⟩ hz.1).mp h
      exact ⟨hp.2.2.2.2, hp.2.2.1⟩
  refine ⟨hc.1, hc.2, ?_⟩
  simp only [replayStep]
  split
  · rw [finish_buf]
    exact (profile_bounds k.p).1
  · exact hbuf

end QRCS.RCS.Record
