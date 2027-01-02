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

import CsxIntegration
import PermutationLaw

/-!
QSA-LEAN-16. Carry the state transition through the derivation, the
initial keyed absorb, every frame and every checkpoint. The same
parameter supplies all calls, regardless of the caller or block number.
-/

set_option autoImplicit false
set_option exponentiation.threshold 2048
set_option maxHeartbeats 1400000
namespace QRCS.CsxSecurity
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
open QRCS.Integration QRCS.Keccak QRCS.SP800185
noncomputable section

/-- A byte permutation in the bit-vector representation of the record model. -/
def transition (K : QRCS.SCB.Keccak) (s : Lanes) : Lanes :=
  fun i => BitVec.ofFin (K 24 (stateBytes s) i)

/-- A finite cSHAKE response. The output length controls the squeeze only. -/
def response (K : QRCS.SCB.Keccak) (r : Nat) (k n c : Bytes) (len : Nat) : QRCS.SCB.Bytes :=
  squeeze (K 24) r (QRCS.SCB.beginXof K r (wire k) (wire n) (wire c)).lanes len

/-- Both KMAC interfaces and the KDF share this one choice of K. -/
def family (K : QRCS.SCB.Keccak) : Family where
  perm := transition K
  expand := fun _ a i =>
    BitVec.ofFin ((response K (xofRate (modeAt a.rate)) (List.ofFn a.master)
      a.name a.custom (i + 1)).getD i 0)
  init := fun _ r key c i => BitVec.ofFin ((setup K r (wire (List.ofFn key)) (wire c)).lanes i)

/-- The fixed instance is the QSA-LEAN-12 family. A single draw supplies
both the forward transition and the inverse on the full byte state. -/
theorem familyLaw :
    family fixed = QRCS.Integration.Csx.concrete ∧
    (∀ (π : QRCS.KeccakSecurity.Ideal) (s : Lanes),
      stateBytes ((family (QRCS.KeccakSecurity.asOracle π)).perm s) = π (stateBytes s) ∧
      π.symm (stateBytes ((family (QRCS.KeccakSecurity.asOracle π)).perm s)) = stateBytes s) ∧
    (∀ x y : QRCS.SCB.Lanes, prob (fun π : QRCS.KeccakSecurity.Ideal => π x = y) =
      1 / (Nat.card QRCS.SCB.Lanes : ℚ)) := by
  refine ⟨rfl, fun π s => ⟨rfl, π.symm_apply_apply (stateBytes s)⟩, ?_⟩
  exact QRCS.KeccakSecurity.permutationLaw.2.2

private theorem mix (K : QRCS.SCB.Keccak) (s : Lanes) (x : Bytes) :
    stateBytes (transition K (fun i => s i ^^^ x[i.val]?.getD 0)) =
      K 24 (fun i => QRCS.SCB.xorByte (stateBytes s i) ((wire x).getD i.val 0)) := by
  have eq : (fun i : Fin 200 => (s i ^^^ x[i.val]?.getD 0).toFin) =
      (fun i => QRCS.SCB.xorByte (stateBytes s i) ((wire x).getD i.val 0)) := by
    funext i
    rw [wire_lookup]
    rfl
  exact congrArg (K 24) eq

/-- Retain all lanes and just the occupied buffer. -/
def view (m : Mac) : QRCS.SCB.Sponge := ⟨stateBytes m.lanes, wire m.buf⟩

/-- The keyed record begins just after the aligned key preamble. -/
def startMac (K : QRCS.SCB.Keccak) (p : Profile) (key : MacKey p) : Mac :=
  ⟨keyed (family K) key, []⟩

private theorem init_view (s : QRCS.SCB.Sponge) (h : s.pending = []) :
    view ⟨fun i => BitVec.ofFin (s.lanes i), []⟩ = s := by
  exact (congrArg (QRCS.SCB.Sponge.mk s.lanes) h).symm

theorem setup_eq (K : QRCS.SCB.Keccak) (p : Profile) (key : MacKey p) :
    view (startMac K p key) = setup K (rate p) (wire (List.ofFn key)) [] := by
  simp only [startMac, keyed, family, rate, show wire [] = [] from rfl]
  exact init_view (setup K 72 (wire (List.ofFn key)) [])
    (keySetup K 72 (wire (List.ofFn key)) [] (by decide)).2.2.2.2

private theorem single (K : QRCS.SCB.Keccak) (p : Profile) (m : Mac) (b : Byte) :
    view (feed p (transition K) m [b]) = QRCS.SCB.absorbByte K (rate p) (view m) b.toFin := by
  have hw : wire m.buf ++ [b.toFin] = wire (m.buf ++ [b]) := (wire_cat m.buf [b]).symm
  rw [feed]
  simp only [QRCS.SCB.absorbByte, view, hw, wire_len]
  split
  · exact congrArg (fun v => QRCS.SCB.Sponge.mk v []) (mix K m.lanes (m.buf ++ [b]))
  · rfl

/-- Updates agree for every byte string from every state, including a rate crossing. -/
private theorem progressBytes :
    ∀ (K : QRCS.SCB.Keccak) (p : Profile) (m : Mac) (x : List Byte),
      view (feed p (transition K) m x) = QRCS.SCB.feed K (rate p) (view m) (wire x) := by
  intro K p m x
  induction x generalizing m with
  | nil => rfl
  | cons b bs ih =>
    change view (feed p (transition K) m ([b] ++ bs)) =
      QRCS.SCB.feed K (rate p) (QRCS.SCB.absorbByte K (rate p) (view m) b.toFin) (wire bs)
    rw [feed_append, ih, single K]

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

theorem tag_eq (K : QRCS.SCB.Keccak) (p : Profile) (s : Lanes) :
    wire (tagPrefix p s) = squeeze (K 24) (rate p) (stateBytes s) (tagBytes p) := by
  rw [squeeze_first _ _ _ _ (by cases p <;> decide), tagPrefix, wire_take, wire_word]
  rfl

/-- Absorb the fixed output length in bits and retain the post-permutation lanes. -/
def endState (K : QRCS.SCB.Keccak) (p : Profile) (s : QRCS.SCB.Sponge) : QRCS.SCB.Sponge :=
  QRCS.SCB.finalizeBytes K (rate p) 0x04
    (QRCS.SCB.feed K (rate p) s (rightEncode (tagBytes p * 8)))

theorem sealState :
    ∀ (K : QRCS.SCB.Keccak) (p : Profile) (m : Mac), m.buf.length < rate p →
      view (finish p (transition K) m).2 = endState K p (view m) ∧
      wire (finish p (transition K) m).1 =
        squeeze (K 24) (rate p) (endState K p (view m)).lanes (tagBytes p) := by
  intro K p m hm
  let a := feed p (transition K) m (rightBits p)
  have ha : a.buf.length < rate p := feed_valid p (transition K) m (rightBits p) hm
  have hv : (view a).pending.length < rate p := by
    change (wire a.buf).length < rate p
    rwa [wire_len]
  have hs : view (finish p (transition K) m).2 = endState K p (view m) := by
    rw [endState, ← trailer p, ← progressBytes K, finalize_block K (rate p) (view a) hv]
    change QRCS.SCB.Sponge.mk (stateBytes (mixBlock (transition K) a.lanes (lastBlock p a.buf))) [] =
      QRCS.SCB.Sponge.mk (K 24 (fun i => QRCS.SCB.xorByte (stateBytes a.lanes i)
        ((QRCS.SCB.finish (rate p) 0x04 (wire a.buf)).getD i.val 0))) []
    rw [← padding p a.buf ha]
    exact congrArg (fun v => QRCS.SCB.Sponge.mk v []) (mix K a.lanes (lastBlock p a.buf))
  refine ⟨hs, ?_⟩
  rw [← hs]
  exact tag_eq K p (mixBlock (transition K) a.lanes (lastBlock p a.buf))

/-- Every finite fresh-record location is a complete KMAC call over the
exact record bytes with a fixed-length trailer and no customization. -/
theorem freshLaw :
    ∀ (K : QRCS.SCB.Keccak) (p : Profile) (key : MacKey p) (L : Nat) (i : Addr L),
      wire (List.ofFn (tagOracle p (family K) key i)) =
        squeeze (K 24) (rate p)
          (QRCS.SCB.beginXof K (rate p)
            (macBody (rate p) (wire (List.ofFn key)) (wire (raw i)) (tagBytes p * 8))
            kmacName []).lanes (tagBytes p) := by
  intro K p key L i
  have hk : (startMac K p key).buf.length < rate p := (profile_bounds p).1
  have hc := (macStreaming K (rate p) (wire (List.ofFn key)) (wire (raw i)) []
    [wire (raw i)] (tagBytes p * 8) (profile_bounds p).1 (by rw [List.flatten_singleton])).1
  change wire (List.ofFn (vectorOf (tagBytes p)
    (finish p (transition K) (feed p (transition K) (startMac K p key) (raw i))).1)) = _
  rw [vector_exact _ _ (finish_length _ _ _), (sealState K p _
    (feed_valid p (transition K) (startMac K p key) (raw i) hk)).2, progressBytes, setup_eq, ← hc]
  rfl

/-- Replay each authenticated frame in the shared byte sponge. A scheduled
checkpoint carries the post-finalization lanes into the next call. -/
def replayBytes (K : QRCS.SCB.Keccak) (p : Profile) (c : Cursor) (s : QRCS.SCB.Sponge) :
    List Event → QRCS.SCB.Sponge
  | [] => s
  | x :: xs =>
    let t := QRCS.SCB.feed K (rate p) s (wire (frame c x))
    replayBytes K p (stepCursor c x) (if finalCall x then endState K p t else t) xs

/-- Set up the keyed sponge once at the initial nonce. -/
def historyBytes (K : QRCS.SCB.Keccak) (p : Profile) (key : MacKey p) (h : QRCS.CSX.Online.History) : QRCS.SCB.Sponge :=
  replayBytes K p ⟨h.nonce, 0⟩ (setup K (rate p) (wire (List.ofFn key)) []) h.calls

private def historySuite (K : QRCS.SCB.Keccak) (p : Profile) : Suite := ⟨p, fun _ => 0, (transition K)⟩

private theorem replay_state (K : QRCS.SCB.Keccak) (p : Profile) (z : Context) (xs : List Event)
    (hz : z.mac.buf.length < rate p) :
    (replay (historySuite K p) z xs).cur = xs.foldl stepCursor z.cur ∧
    (replay (historySuite K p) z xs).mac.buf.length < rate p ∧
    view (replay (historySuite K p) z xs).mac = replayBytes K p z.cur (view z.mac) xs := by
  induction xs generalizing z with
  | nil => exact ⟨rfl, hz, rfl⟩
  | cons x xs ih =>
    let m := feed p (transition K) z.mac (frame z.cur x)
    let t := QRCS.SCB.feed K (rate p) (view z.mac) (wire (frame z.cur x))
    have hm : m.buf.length < rate p := feed_valid p (transition K) z.mac (frame z.cur x) hz
    have hfeed : view m = t := progressBytes K p z.mac (frame z.cur x)
    have valid : (replayStep (historySuite K p) z x).mac.buf.length < rate p := by
      change (if finalCall x then (finish p (transition K) m).2 else m).buf.length < rate p
      split
      · rw [finish_buf]
        exact (profile_bounds p).1
      · exact hm
    have bridge : view (replayStep (historySuite K p) z x).mac =
        (if finalCall x then endState K p t else t) := by
      change view (if finalCall x then (finish p (transition K) m).2 else m) = _
      cases finalCall x
      · exact hfeed
      · exact (sealState K p m hm).1.trans (congrArg (endState K p) hfeed)
    obtain ⟨hc, hb, hs⟩ := ih (replayStep (historySuite K p) z x) valid
    exact ⟨hc, hb, hs.trans (congrArg
      (fun u => replayBytes K p (stepCursor z.cur x) u xs) bridge)⟩

/-- All histories agree on the cursor, valid buffer and complete retained
sponge. At every indexed node the tag is the corresponding lane prefix. -/
theorem historyLaw :
    ∀ (K : QRCS.SCB.Keccak) (p : Profile) (key : MacKey p) (h : QRCS.CSX.Online.History),
      (QRCS.CSX.Online.chainState p (family K) key h).cur = QRCS.CSX.Online.cursor h ∧
      (QRCS.CSX.Online.chainState p (family K) key h).mac.buf.length < rate p ∧
      view (QRCS.CSX.Online.chainState p (family K) key h).mac = historyBytes K p key h ∧
      (∀ (L : Nat) (i : QRCS.CSX.Online.Node L), i.val = h →
        wire (List.ofFn (QRCS.CSX.Online.chainTag p (family K) key i)) =
          squeeze (K 24) (rate p) (historyBytes K p key h).lanes (tagBytes p)) := by
  intro K p key h
  have hz : (startMac K p key).buf.length < rate p := (profile_bounds p).1
  have base := replay_state K p ⟨⟨h.nonce, 0⟩, startMac K p key⟩ h.calls hz
  have hs : view (QRCS.CSX.Online.chainState p (family K) key h).mac = historyBytes K p key h :=
    base.2.2.trans (congrArg (fun s => replayBytes K p ⟨h.nonce, 0⟩ s h.calls) (setup_eq K p key))
  refine ⟨base.1, base.2.1, hs, ?_⟩
  intro L i hi
  rw [← hi] at hs ⊢
  have len : (tagPrefix p (QRCS.CSX.Online.chainState p (family K) key i.val).mac.lanes).length =
      tagBytes p := by
    have small : tagBytes p ≤ 200 := by cases p <;> decide
    simp only [tagPrefix, List.length_take, List.length_ofFn, Nat.min_eq_left small]
  rw [QRCS.CSX.Online.chainTag, vector_exact _ _ len, tag_eq K]
  exact congrArg (fun s : QRCS.SCB.Sponge => squeeze (K 24) (rate p) s.lanes (tagBytes p)) hs

end
end QRCS.CsxSecurity
