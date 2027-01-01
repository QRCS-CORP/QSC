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

import RcsProjection
import IntegrationBytes

/-! QSA-LEAN-12. Concrete RCS requests, tag oracles and retained checkpoints. -/
set_option autoImplicit false
set_option exponentiation.threshold 2048
set_option maxHeartbeats 900000
namespace QRCS.Integration.Rcs
open QRCS.Keccak QRCS.SP800185
open QRCS.RCS.Model QRCS.RCS.Derivation
open QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

/-- A view of the complete permutation state and its occupied byte prefix. -/
def view (m : Mac) : QRCS.SCB.Sponge := ⟨stateBytes m.lanes, wire m.buf⟩

/-- A single public fixed-permutation instance. Only the on-profile calls
made by the original family interfaces are interpreted. -/
def concrete : Family where
  perm := bitState
  expand := fun _ r k n c => readStream (modeAt r) (wire k) (wire n) (wire c)
  init := fun _ p key i => BitVec.ofFin ((setup fixed (rate p) (wire key) []).lanes i)

/-- The keyed record begins just after the aligned key preamble. -/
def startMac (p : Profile) (key : MacKey p) : Mac :=
  ⟨concrete.init concrete.perm p (List.ofFn key), []⟩

theorem setup_eq (p : Profile) (key : MacKey p) :
    view (startMac p key) = setup fixed (rate p) (wire (List.ofFn key)) [] := by
  have hp := (keySetup fixed (rate p) (wire (List.ofFn key)) [] (profile_bounds p).1).2.2.2.2
  change QRCS.SCB.Sponge.mk (setup fixed (rate p) (wire (List.ofFn key)) []).lanes [] = _
  exact (congrArg (QRCS.SCB.Sponge.mk (setup fixed (rate p) (wire (List.ofFn key)) []).lanes) hp).symm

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

/-- A finite cSHAKE response covering both slices, including the unused
tail of the last schedule block. The quantitative view agrees byte for byte. -/
theorem keySlices :
    ∀ (p : Profile) (E : QRCS.Quantitative.Environment) (d : Domain) (m : Master p),
      let s := seed p concrete d m
      let x := cshake (modeAt (rate p)) (wire (List.ofFn m)) (wire (derivationName p))
        (wire d.info) (macOffset p + macBytes p)
      let pair := QRCS.RCS.Quant.pieces (QRCS.RCS.Quant.rows concrete E) d p m
      wire (referenceBytes p s) = x ∧
      wire (derive p s).roundData = x.take (expanded p) ∧
      wire (List.ofFn (joint p concrete d m).2) = x.drop (macOffset p) ∧
      (∀ (i : Fin (rounds p + 1)) (j : Fin 32),
        pair.1 ⟨32 * i.val + j.val, (round_read p s i j).1⟩ =
          QRCS.RCS.Quant.encode ((joint p concrete d m).1 i j)) ∧
      (∀ j, pair.2 j = QRCS.RCS.Quant.encode ((joint p concrete d m).2 j)) := by
  intro p E d m
  let s := seed p concrete d m
  let x := cshake (modeAt (rate p)) (wire (List.ofFn m)) (wire (derivationName p))
    (wire d.info) (macOffset p + macBytes p)
  have hr : wire (referenceBytes p s) = x := by
    have h := stream_window (modeAt (rate p)) (wire (List.ofFn m)) (wire (derivationName p))
      (wire d.info) 0 (macOffset p + macBytes p) (macOffset p + macBytes p) (by omega)
    have hl : x.length = macOffset p + macBytes p := (csOutput (modeAt (rate p)) (wire (List.ofFn m)) (wire (derivationName p)) (wire d.info) 0 (macOffset p + macBytes p)).1
    change wire (referenceBytes p s) = (x.drop 0).take (macOffset p + macBytes p) at h
    rw [List.drop_zero, List.take_of_length_le (by omega)] at h
    exact h
  refine ⟨hr, ?_, ?_, (QRCS.RCS.Quant.projection.2.1 p concrete E d m)⟩
  · rw [(reference_slices p s).1, wire_take, hr]
  · rw [(joint_exact p concrete d m).2.1, (reference_slices p s).2, wire_drop, hr]

/-- Replay each authenticated frame in the shared byte sponge. A scheduled
checkpoint carries the post-finalization lanes into the next call. -/
def replayBytes (p : Profile) (c : Cursor) (s : QRCS.SCB.Sponge) :
    List Event → QRCS.SCB.Sponge
  | [] => s
  | x :: xs =>
    let t := QRCS.SCB.feed fixed (rate p) s (wire (frame c x))
    replayBytes p (stepCursor c x) (if finalCall x then endState p t else t) xs

/-- Set up the keyed sponge once at the initial nonce. -/
def historyBytes (p : Profile) (key : MacKey p) (h : QRCS.RCS.Online.History) : QRCS.SCB.Sponge :=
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
    ∀ (p : Profile) (key : MacKey p) (h : QRCS.RCS.Online.History),
      (QRCS.RCS.Online.chainState p concrete key h).cur = QRCS.RCS.Online.cursor h ∧
      (QRCS.RCS.Online.chainState p concrete key h).mac.buf.length < rate p ∧
      view (QRCS.RCS.Online.chainState p concrete key h).mac = historyBytes p key h ∧
      (∀ (L : Nat) (i : QRCS.RCS.Online.Node L), i.val = h →
        wire (List.ofFn (QRCS.RCS.Online.chainTag p concrete key i)) =
          squeeze keccakF (rate p) (historyBytes p key h).lanes (tagBytes p)) := by
  intro p key h
  have hz : (startMac p key).buf.length < rate p := (profile_bounds p).1
  have base := replay_state p ⟨⟨h.nonce, 0⟩, startMac p key⟩ h.calls hz
  have hs : view (QRCS.RCS.Online.chainState p concrete key h).mac = historyBytes p key h :=
    base.2.2.trans (congrArg (fun s => replayBytes p ⟨h.nonce, 0⟩ s h.calls) (setup_eq p key))
  refine ⟨base.1, base.2.1, hs, ?_⟩
  intro L i hi
  rw [← hi] at hs ⊢
  have len : (tagPrefix p (QRCS.RCS.Online.chainState p concrete key i.val).mac.lanes).length =
      tagBytes p := by
    have small : tagBytes p ≤ 200 := by cases p <;> decide
    simp only [tagPrefix, List.length_take, List.length_ofFn, Nat.min_eq_left small]
  rw [QRCS.RCS.Online.chainTag, vector_exact _ _ len, tag_eq]
  exact congrArg (fun s : QRCS.SCB.Sponge => squeeze keccakF (rate p) s.lanes (tagBytes p)) hs

end
end QRCS.Integration.Rcs
