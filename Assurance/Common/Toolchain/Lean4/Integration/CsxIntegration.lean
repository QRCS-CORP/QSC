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

import CsxProjection
import IntegrationBytes

/-! QSA-LEAN-12. Concrete CSX requests, tag oracles and retained checkpoints. -/
set_option autoImplicit false
set_option exponentiation.threshold 2048
set_option maxHeartbeats 900000
namespace QRCS.Integration.Csx
open QRCS.Keccak QRCS.SP800185
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
noncomputable section

/-- A view of the complete permutation state and its occupied byte prefix. -/
def view (m : Mac) : QRCS.SCB.Sponge := ⟨stateBytes m.lanes, wire m.buf⟩

/-- A single public fixed-permutation instance. Only the on-profile calls
made by the original family interfaces are interpreted. -/
def concrete : Family where
  perm := bitState
  expand := fun _ a => readStream (modeAt a.rate) (wire (List.ofFn a.master))
    (wire a.name) (wire a.custom)
  init := fun _ r key c i => BitVec.ofFin ((setup fixed r (wire (List.ofFn key)) (wire c)).lanes i)

/-- The keyed record begins just after the aligned key preamble. -/
def startMac (p : Profile) (key : MacKey p) : Mac :=
  ⟨keyed concrete key, []⟩

private theorem init_view (s : QRCS.SCB.Sponge) (h : s.pending = []) :
    view ⟨fun i => BitVec.ofFin (s.lanes i), []⟩ = s := by
  exact (congrArg (QRCS.SCB.Sponge.mk s.lanes) h).symm

theorem setup_eq (p : Profile) (key : MacKey p) :
    view (startMac p key) = setup fixed (rate p) (wire (List.ofFn key)) [] := by
  simp only [startMac, keyed, concrete, rate, show wire [] = [] from rfl]
  exact init_view (setup fixed 72 (wire (List.ofFn key)) [])
    (keySetup fixed 72 (wire (List.ofFn key)) [] (by decide)).2.2.2.2

private theorem single (p : Profile) (m : Mac) (b : Byte) :
    view (feed p bitState m [b]) = QRCS.SCB.absorbByte fixed (rate p) (view m) b.toFin := by
  have hw : wire m.buf ++ [b.toFin] = wire (m.buf ++ [b]) := (wire_cat m.buf [b]).symm
  rw [feed]
  simp only [QRCS.SCB.absorbByte, view, hw, wire_len]
  split
  · exact congrArg (fun v => QRCS.SCB.Sponge.mk v []) (wire_mix m.lanes (m.buf ++ [b]))
  · rfl

/-- Updates agree for every byte string from every state, including a rate crossing. -/
theorem progressBytes :
    ∀ (p : Profile) (m : Mac) (x : List Byte),
      view (feed p bitState m x) = QRCS.SCB.feed fixed (rate p) (view m) (wire x) := by
  intro p m x
  induction x generalizing m with
  | nil => rfl
  | cons b bs ih =>
    change view (feed p bitState m ([b] ++ bs)) =
      QRCS.SCB.feed fixed (rate p) (QRCS.SCB.absorbByte fixed (rate p) (view m) b.toFin) (wire bs)
    rw [feed_append, ih, single]

private theorem padding (p : Profile) (x : List Byte) (h : x.length < rate p) :
    wire (lastBlock p x) = QRCS.SCB.finish (rate p) 0x04 (wire x) := by
  rw [pad_eq _ _ (by rwa [wire_len]), wire_len, lastBlock]
  split
  · rw [wire_cat]
    rfl
  · rw [wire_cat, wire_cat, wire_cat, wire_zeros]
    rfl

private theorem trailer (p : Profile) : wire (rightBits p) = rightEncode (tagBytes p * 8) := by
  cases p <;> rfl

theorem tag_eq (p : Profile) (s : Lanes) :
    wire (tagPrefix p s) = squeeze keccakF (rate p) (stateBytes s) (tagBytes p) := by
  rw [squeeze_first _ _ _ _ (by cases p <;> decide), tagPrefix, wire_take, wire_word]
  rfl

/-- Absorb the fixed output length in bits and retain the post-permutation lanes. -/
def endState (p : Profile) (s : QRCS.SCB.Sponge) : QRCS.SCB.Sponge :=
  QRCS.SCB.finalizeBytes fixed (rate p) 0x04
    (QRCS.SCB.feed fixed (rate p) s (rightEncode (tagBytes p * 8)))

theorem «seal» :
    ∀ (p : Profile) (m : Mac), m.buf.length < rate p →
      view (finish p bitState m).2 = endState p (view m) ∧
      wire (finish p bitState m).1 =
        squeeze keccakF (rate p) (endState p (view m)).lanes (tagBytes p) := by
  intro p m hm
  let a := feed p bitState m (rightBits p)
  have ha : a.buf.length < rate p := feed_valid p bitState m (rightBits p) hm
  have hv : (view a).pending.length < rate p := by
    change (wire a.buf).length < rate p
    rwa [wire_len]
  have hs : view (finish p bitState m).2 = endState p (view m) := by
    rw [endState, ← trailer p, ← progressBytes, finalize_block fixed (rate p) (view a) hv]
    change QRCS.SCB.Sponge.mk (stateBytes (mixBlock bitState a.lanes (lastBlock p a.buf))) [] =
      QRCS.SCB.Sponge.mk (fixed 24 (fun i => QRCS.SCB.xorByte (stateBytes a.lanes i)
        ((QRCS.SCB.finish (rate p) 0x04 (wire a.buf)).getD i.val 0))) []
    rw [← padding p a.buf ha]
    exact congrArg (fun v => QRCS.SCB.Sponge.mk v []) (wire_mix a.lanes (lastBlock p a.buf))
  refine ⟨hs, ?_⟩
  rw [← hs]
  exact tag_eq p (mixBlock bitState a.lanes (lastBlock p a.buf))

/-- Complete KMAC of the fresh message, with an empty customization field. -/
private theorem oneShot (p : Profile) (key : MacKey p) (x : Bytes) :
    wire (finish p bitState (feed p bitState (startMac p key) x)).1 =
      kmac (modeAt (rate p)) (wire (List.ofFn key)) (wire x) [] (tagBytes p) := by
  have hk : (startMac p key).buf.length < rate p := (profile_bounds p).1
  have hr : xofRate (modeAt (rate p)) = rate p := by cases p <;> rfl
  have hc := (macConcrete (modeAt (rate p)) (wire (List.ofFn key)) (wire x) []
    [wire x] (tagBytes p) (by rw [List.flatten_singleton])).1
  have he (r : Nat) (k y : QRCS.SCB.Bytes) (n : Nat) :
      macEnd fixed r k [] [y] n = QRCS.SCB.finalizeBytes fixed r 0x04
        (QRCS.SCB.feed fixed r (QRCS.SCB.feed fixed r (setup fixed r k []) y)
          (rightEncode n)) := rfl
  rw [(«seal» p _ (feed_valid p bitState (startMac p key) x hk)).2, progressBytes,
    setup_eq, hc, hr, he, endState]

/-- All finite table entries, and specifically each in-range authenticated
record location, give the concrete KMAC bytes on the model's own framing. -/
theorem freshTags :
    ∀ (p : Profile) (key : MacKey p) (L : Nat),
      (∀ i : Addr L, wire (List.ofFn (tagOracle p concrete key i)) =
        kmac (modeAt (rate p)) (wire (List.ofFn key)) (wire (raw i)) [] (tagBytes p)) ∧
      (∀ (h : Header) (ct : Bytes), volume h ct.length ≤ L →
        wire (List.ofFn (tagOracle p concrete key (location L h ct))) =
          kmac (modeAt (rate p)) (wire (List.ofFn key)) (wire (encoded h ct)) [] (tagBytes p)) := by
  intro p key L
  have ht (i : Addr L) : wire (List.ofFn (tagOracle p concrete key i)) =
      kmac (modeAt (rate p)) (wire (List.ofFn key)) (wire (raw i)) [] (tagBytes p) := by
    change wire (List.ofFn (vectorOf (tagBytes p)
      (finish p bitState (feed p bitState (startMac p key) (raw i))).1)) = _
    rw [vector_exact _ _ (finish_length _ _ _), oneShot]
  refine ⟨ht, ?_⟩
  intro h ct hv
  rw [ht, location, address_exact _ _ (by rwa [encoded_length])]

/-- The normalized fourteen-byte name feeds a single QSC cSHAKE512
request. The two words are separated by the eight skipped bytes. -/
theorem keySlices :
    ∀ (p : Profile) (E : QRCS.Quantitative.Environment) (d : Domain) (m : Master p),
      let x := cshake .qsc512 (wire (List.ofFn m)) (wire (KeyModel.effectiveName d.info)) [] 136
      (KeyModel.effectiveName d.info).length = 14 ∧
      wire (List.ofFn (joint p concrete d m).1) = x.take 64 ∧
      wire (List.ofFn (joint p concrete d m).2) = x.drop 72 ∧
      QRCS.CSX.Quant.pieces (QRCS.CSX.Quant.rows concrete E) d p m =
        (QRCS.CSX.Quant.toOctets (joint p concrete d m).1,
          QRCS.CSX.Quant.toOctets (joint p concrete d m).2) := by
  intro p E d m
  let k := wire (List.ofFn m)
  let a := wire (KeyModel.effectiveName d.info)
  let x := cshake .qsc512 k a [] 136
  have hx : x.length = 136 := (csOutput .qsc512 k a [] 0 136).1
  refine ⟨?_, ?_, ?_, QRCS.CSX.Quant.projection.2.2.1 p concrete E d m⟩
  · unfold KeyModel.effectiveName
    split
    · rfl
    · rw [List.length_append, List.length_take, List.length_replicate]
      omega
  · have h := stream_window .qsc512 k a [] 0 64 136 (by decide)
    rw [List.drop_zero] at h
    exact h
  · have h := stream_window .qsc512 k a [] 72 64 136 (by decide)
    have hd : (x.drop 72).length ≤ 64 := by rw [List.length_drop, hx]
    rw [List.take_of_length_le hd] at h
    exact h

/-- Replay each authenticated frame in the shared byte sponge. A scheduled
checkpoint carries the post-finalization lanes into the next call. -/
def replayBytes (p : Profile) (c : Cursor) (s : QRCS.SCB.Sponge) :
    List Event → QRCS.SCB.Sponge
  | [] => s
  | x :: xs =>
    let t := QRCS.SCB.feed fixed (rate p) s (wire (frame c x))
    replayBytes p (stepCursor c x) (if finalCall x then endState p t else t) xs

/-- Set up the keyed sponge once at the initial nonce. -/
def historyBytes (p : Profile) (key : MacKey p) (h : QRCS.CSX.Online.History) : QRCS.SCB.Sponge :=
  replayBytes p ⟨h.nonce, 0⟩ (setup fixed (rate p) (wire (List.ofFn key)) []) h.calls

private def historySuite (p : Profile) : Suite := ⟨p, fun _ => 0, bitState⟩

private theorem replay_state (p : Profile) (z : Context) (xs : List Event)
    (hz : z.mac.buf.length < rate p) :
    (replay (historySuite p) z xs).cur = xs.foldl stepCursor z.cur ∧
    (replay (historySuite p) z xs).mac.buf.length < rate p ∧
    view (replay (historySuite p) z xs).mac = replayBytes p z.cur (view z.mac) xs := by
  induction xs generalizing z with
  | nil => exact ⟨rfl, hz, rfl⟩
  | cons x xs ih =>
    let m := feed p bitState z.mac (frame z.cur x)
    let t := QRCS.SCB.feed fixed (rate p) (view z.mac) (wire (frame z.cur x))
    have hm : m.buf.length < rate p := feed_valid p bitState z.mac (frame z.cur x) hz
    have hfeed : view m = t := progressBytes p z.mac (frame z.cur x)
    have valid : (replayStep (historySuite p) z x).mac.buf.length < rate p := by
      change (if finalCall x then (finish p bitState m).2 else m).buf.length < rate p
      split
      · rw [finish_buf]
        exact (profile_bounds p).1
      · exact hm
    have bridge : view (replayStep (historySuite p) z x).mac =
        (if finalCall x then endState p t else t) := by
      change view (if finalCall x then (finish p bitState m).2 else m) = _
      cases finalCall x
      · exact hfeed
      · exact («seal» p m hm).1.trans (congrArg (endState p) hfeed)
    obtain ⟨hc, hb, hs⟩ := ih (replayStep (historySuite p) z x) valid
    exact ⟨hc, hb, hs.trans (congrArg
      (fun u => replayBytes p (stepCursor z.cur x) u xs) bridge)⟩

/-- All histories agree on the cursor, valid buffer and complete retained
sponge. At every indexed node the tag is the corresponding lane prefix. -/
theorem history :
    ∀ (p : Profile) (key : MacKey p) (h : QRCS.CSX.Online.History),
      (QRCS.CSX.Online.chainState p concrete key h).cur = QRCS.CSX.Online.cursor h ∧
      (QRCS.CSX.Online.chainState p concrete key h).mac.buf.length < rate p ∧
      view (QRCS.CSX.Online.chainState p concrete key h).mac = historyBytes p key h ∧
      (∀ (L : Nat) (i : QRCS.CSX.Online.Node L), i.val = h →
        wire (List.ofFn (QRCS.CSX.Online.chainTag p concrete key i)) =
          squeeze keccakF (rate p) (historyBytes p key h).lanes (tagBytes p)) := by
  intro p key h
  have hz : (startMac p key).buf.length < rate p := (profile_bounds p).1
  have base := replay_state p ⟨⟨h.nonce, 0⟩, startMac p key⟩ h.calls hz
  have hs : view (QRCS.CSX.Online.chainState p concrete key h).mac = historyBytes p key h :=
    base.2.2.trans (congrArg (fun s => replayBytes p ⟨h.nonce, 0⟩ s h.calls) (setup_eq p key))
  refine ⟨base.1, base.2.1, hs, ?_⟩
  intro L i hi
  rw [← hi] at hs ⊢
  have len : (tagPrefix p (QRCS.CSX.Online.chainState p concrete key i.val).mac.lanes).length =
      tagBytes p := by
    have small : tagBytes p ≤ 200 := by cases p <;> decide
    simp only [tagPrefix, List.length_take, List.length_ofFn, Nat.min_eq_left small]
  rw [QRCS.CSX.Online.chainTag, vector_exact _ _ len, tag_eq]
  exact congrArg (fun s : QRCS.SCB.Sponge => squeeze keccakF (rate p) s.lanes (tagBytes p)) hs

end
end QRCS.Integration.Csx
