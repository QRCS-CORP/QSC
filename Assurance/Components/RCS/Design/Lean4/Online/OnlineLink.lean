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

import OnlineChain

/-! RCS-06. The history oracle and the state carried by the RCS-04
record machine agree through all prefixes, including finalized calls. -/

set_option autoImplicit false
namespace QRCS.RCS.Online
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

private theorem stream_free (p : Profile) (f : Perm) (s t : Stream) (z : Context)
    (xs : List Event) : replay ⟨p,s,f⟩ z xs = replay ⟨p,t,f⟩ z xs := by
  induction xs generalizing z with
  | nil => rfl
  | cons x xs ih => exact ih (replayStep ⟨p,s,f⟩ z x)

private theorem replay_append (k : Suite) (z : Context) (xs ys : List Event) :
    replay k z (xs ++ ys) = replay k (replay k z xs) ys := by
  induction xs generalizing z with
  | nil => rfl
  | cons x xs ih => exact ih _

/-- Histories with a common prefix share the same state there. Processing
any suffix from that state is exactly equivalent to full-prefix simulation. -/
theorem chain_concat (p : Profile) (e : Family) (key : MacKey p) (s : Stream)
    (h : History) (xs : List Event) :
    chainState p e key ⟨h.nonce,h.calls ++ xs⟩ =
      replay ⟨p,s,e.perm⟩ (chainState p e key h) xs := by
  unfold chainState
  rw [replay_append, stream_free p e.perm _ s _ xs]

theorem chain_resume (p : Profile) (e : Family) (key : MacKey p) (s : Stream)
    (h : History) (x : Event) :
    chainState p e key (extend h x) = move ⟨p,s,e.perm⟩ (chainState p e key h) x := by
  rw [extend, chain_concat p e key s, replay, replay, move_eq]

private theorem replay_context (k : Suite) (z : Context) (xs : List Event)
    (ok : z.mac.buf.length < rate k.p) :
    (replay k z xs).cur = xs.foldl stepCursor z.cur ∧
    (replay k z xs).mac.buf.length < rate k.p := by
  induction xs generalizing z with
  | nil => exact ⟨rfl,ok⟩
  | cons x xs ih =>
    apply ih (replayStep k z x)
    simp only [replayStep]
    split
    · rw [finish_buf]
      exact (profile_bounds _).1
    · exact feed_valid _ _ _ _ ok

theorem chain_context (p : Profile) (e : Family) (key : MacKey p) (h : History) :
    (chainState p e key h).cur = cursor h ∧
    (chainState p e key h).mac.buf.length < rate p := by
  unfold chainState cursor
  exact replay_context ⟨p,fun _ => 0,e.perm⟩ _ h.calls (profile_bounds p).1

/-- The newly retained lanes are precisely the lanes used for tag extraction.
Only the pending buffer is emptied. This applies at every checkpoint. -/
theorem chain_squeeze (p : Profile) (e : Family) (key : MacKey p) (s : Stream)
    (h : History) (ct : Bytes) (L : ℕ) (hn : h.nonce < 2^256)
    (cap : mass (extend h (.chunk ct true)) ≤ L) :
    let k : Suite := ⟨p,s,e.perm⟩
    let z := chainState p e key h
    let x := Event.chunk ct true
    let v := retained p e.perm (absorb k z x)
    chainState p e key (extend h x) = ⟨stepCursor (cursor h) x, ⟨v, []⟩⟩ ∧
    List.ofFn (chainTag p e key (index L (extend h x))) = expectedCode k z ct := by
  let k : Suite := ⟨p,s,e.perm⟩
  let z := chainState p e key h
  let x := Event.chunk ct true
  have cur : z.cur = cursor h := (chain_context p e key h).1
  have buf : (absorb k z x).buf.length < rate p := by
    rw [absorb_frame]
    exact feed_valid _ _ _ _ (chain_context p e key h).2
  have fin := finish_exact p e.perm (absorb k z x) buf
  have step : chainState p e key (extend h x) =
      ⟨stepCursor (cursor h) x, ⟨retained p e.perm (absorb k z x), []⟩⟩ := by
    rw [chain_resume p e key s]
    change Context.mk (stepCursor z.cur x) (finish p e.perm (absorb k z x)).2 = _
    rw [cur, fin.1]
  refine ⟨step, ?_⟩
  change List.ofFn (chainTag p e key (index L (extend h x))) =
    (finish p e.perm (absorb k z x)).1
  rw [chainTag, index_exact L (extend h x) hn cap, step, fin.1]
  apply vector_exact
  have len := fin.2.1
  rw [fin.1] at len
  exact len

def keyedSuite (p : Profile) (e : Family) (d : Domain) (m : Master p) : Suite :=
  ⟨p,seed p e d m,e.perm⟩

/-- Replay uses the MAC key from the actual RCS expansion. -/
theorem chain_start (p : Profile) (e : Family) (d : Domain) (m : Master p)
    (h : History) :
    let k := keyedSuite p e d m
    chainState p e (joint p e d m).2 h = replay k (start k (e.init e.perm) h.nonce) h.calls := by
  simp only [chainState, (joint_exact p e d m).2.1, keyedSuite, start]
  exact stream_free p e.perm _ _ _ _

/-- Every admitted payload produces the same wire event and live state.
Only the final call of each checkpoint discloses a tag. -/
theorem chain_send (p : Profile) (e : Family) (d : Domain) (m : Master p)
    (h : History) (a : Peer) (msg : Bytes) (q : Bool) (L : ℕ) (hn : h.nonce < 2^256)
    (ok : allowed (keyedSuite p e d m) a (chainState p e (joint p e d m).2 h)
      (.chunk msg q) = true) (cap : mass (extend h (.chunk msg q)) ≤ L) :
    let k := keyedSuite p e d m
    let keys := joint p e d m
    let z := chainState p e keys.2 h
    let ct := crypt (blockOracle p keys.1) (cursor h).nonce msg
    let x := Event.chunk ct q
    let code := if q then List.ofFn (chainTag p e keys.2 (index L (extend h x))) else []
    send k a z (.chunk msg q) =
      some (⟨x,code⟩, chainState p e keys.2 (extend h x)) := by
  let k := keyedSuite p e d m
  let key := (joint p e d m).2
  let z := chainState p e key h
  let ct := crypt (blockOracle p (joint p e d m).1) (cursor h).nonce msg
  have tr : transform k a z.cur (.chunk msg q) = .chunk ct q := by
    simp only [transform, ct, z, (chain_context p e key h).1, (joint_exact p e d m).2.2 a.vector,
      k, keyedSuite]
  have bound : mass (extend h (.chunk ct q)) ≤ L := by
    simp only [mass_extend, frame, List.length_append, little_length, suffix, stepCursor, ct, crypt_length] at cap ⊢
    exact cap
  have code : (stamp k z (.chunk ct q)).1 =
      if q then List.ofFn (chainTag p e key (index L (extend h (.chunk ct q)))) else [] := by
    cases q with
    | false => rfl
    | true => exact (chain_squeeze p e key k.stream h ct L hn bound).2.symm
  dsimp only
  rw [send, ite_eq_left ok, protect, tr]
  dsimp only
  rw [code, chain_resume p e key k.stream]
  rfl

/-- On success the next state is the extended history state, and all
quarantined bytes are released. A failed tag disposes the context, leaves
the current output buffer untouched, and clears the caller quarantine. -/
theorem chain_receive (p : Profile) (e : Family) (d : Domain) (m : Master p)
    (h : History) (a : Peer) (ct held old : Bytes) (t : Tag p) (L : ℕ)
    (hn : h.nonce < 2^256) (cap : mass (extend h (.chunk ct true)) ≤ L)
    (ok : allowed (keyedSuite p e d m) a (chainState p e (joint p e d m).2 h)
      (.chunk ct true) = true) :
    let k := keyedSuite p e d m
    let keys := joint p e d m
    let z := chainState p e keys.2 h
    let g := extend h (.chunk ct true)
    let code := chainTag p e keys.2 (index L g)
    let msg := crypt (blockOracle p keys.1) (cursor h).nonce ct
    let r := receive k a z ⟨.chunk ct true, List.ofFn t⟩
    (t = code → r = .ok (.chunk msg true) (chainState p e keys.2 g) ∧
      deliver held r = (held ++ msg, [])) ∧
    (t ≠ code → r = .disposed ∧ written old r = old ∧ deliver held r = ([], [])) := by
  let k := keyedSuite p e d m
  let key := (joint p e d m).2
  let z := chainState p e key h
  have tag := (chain_squeeze p e key k.stream h ct L hn cap).2
  have tr : transform k a z.cur (.chunk ct true) =
      .chunk (crypt (blockOracle p (joint p e d m).1) (cursor h).nonce ct) true := by
    simp only [transform, z, (chain_context p e key h).1, (joint_exact p e d m).2.2 a.vector,
      k, keyedSuite]
  dsimp only
  constructor
  · intro eq
    have good :
        receive k a z ⟨.chunk ct true, expectedCode k z ct⟩ =
          .ok (transform k a z.cur (.chunk ct true)) (move k z (.chunk ct true)) := by
      change allowed k a z (.chunk ct true) = true at ok
      simp only [receive, expectedCode, ok, honest_code, ↓reduceIte]
    change List.ofFn (chainTag p e key (index L (extend h (.chunk ct true)))) =
      expectedCode k z ct at tag
    rw [eq, tag, good, tr, chain_resume p e key k.stream]
    exact ⟨rfl, rfl⟩
  · intro ne
    apply mismatch k a z ct (List.ofFn t) old held ok
    intro eq
    exact ne (List.ofFn_injective (eq.trans tag.symm))

end
end QRCS.RCS.Online
