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

import RecRelease
import RecExamples

/-! QSA-LEAN-04. CSX-04, exact record and caller semantics. -/

set_option autoImplicit false
namespace QRCS.CSX.Record
open QRCS.CSX.Counter

/-- Admission expressed solely in terms of the public schedule. -/
def legal (p : Profile) (h : Host) (c : Cursor) : Shape → Prop
  | .aad n => n < 2^32
  | .chunk n q => 0 < n ∧ c.total + n < 2^64 - 1 ∧
      n + (if q then tagBytes p else 0) ≤ sizeMax h ∧ c.nonce + charge n < 2^128

def afterCall (c : Cursor) : Shape → Cursor
  | .aad _ => c
  | .chunk n q => advance c ⟨n, q, 0⟩

def Scheduled (p : Profile) (h g : Host) (c : Cursor) : List Shape → Prop
  | [] => True
  | x :: xs => legal p h c x ∧ legal p g c x ∧ Scheduled p h g (afterCall c x) xs

theorem entry_iff (k : Suite) (a : Peer) (z : Context) (x : Event) (hz : Live k z) :
    allowed k a z x = true ↔ legal k.p a.host z.cur (shape x) := by
  cases x with
  | aad b => simp [allowed, legal, shape]
  | chunk v q =>
    have pos : z.mac.buf.length < 72 := hz.2.2
    rw [allowed, check_iff _ _ _ hz.1, Permitted, and_iff_right pos]
    rfl

theorem schedule_iff (k : Suite) (a b : Peer) (z : Context) (xs : List Event) (hz : Live k z) :
    Fits k a b z xs ↔ Scheduled k.p a.host b.host z.cur (xs.map shape) := by
  induction xs generalizing z with
  | nil => exact Iff.rfl
  | cons x xs ih =>
    rw [Fits, List.map_cons, Scheduled, ← entry_iff k a z x hz, ← entry_iff k b z x hz]
    by_cases ok : allowed k a z x = true
    · have valid := live_move k a z (transform k a z.cur x) hz ((same_check k a a z x).trans ok)
      have update : (move k z (transform k a z.cur x)).cur = afterCall z.cur (shape x) := by
        cases x <;> simp only [move, stepCursor, afterCall, shape, transform, crypt_length]
      rw [ih _ valid, update]
    · simp [ok]

theorem aad_rules (k : Suite) (b : Peer) (z : Context) (xs : List Byte) :
    (allowed k b z (.aad xs) = true ↔ xs.length < 2^32) ∧
    frame z.cur (.aad []) = [] ∧ move k z (.aad []) = z ∧
    (xs ≠ [] → xs.length < 2^32 →
      frame z.cur (.aad xs) = xs ++ little 4 xs.length ∧
      decode (little 4 xs.length) = xs.length) ∧
    (2^32 ≤ xs.length → receive k b z ⟨.aad xs, []⟩ = .disposed) := by
  refine ⟨by simp [allowed], rfl, rfl, ?_, ?_⟩
  · intro nonempty small
    refine ⟨?_, decode_little _ _ (by omega)⟩
    cases xs with
    | nil => contradiction
    | cons => rfl
  · intro big
    simp only [receive, allowed, decide_eq_true_iff, Nat.not_lt.mpr big, ↓reduceIte]

theorem frame_final (k : Suite) (b : Peer) (z : Context) (ct : List Byte)
    (hz : Live k z) (h : allowed k b z (.chunk ct true) = true) :
    let x := Event.chunk ct true
    let u := stepCursor z.cur x
    frame z.cur x = little 16 z.cur.nonce ++ ct ++ suffix u ∧
      decode (little 16 z.cur.nonce) = z.cur.nonce ∧
      (suffix u).length = 8 ∧ decode (suffix u) = z.cur.total + ct.length := by
  have hc := (live_move k b z _ hz h).2.1
  exact ⟨rfl, decode_little _ _ (by have := hz.1; omega), suffix_exact _ hc⟩

theorem schedule_agreement (k : Suite) (a b : Peer) (z : Context) (held : List Byte)
    (xs : List Event) (hz : Live k z)
    (ok : Scheduled k.p a.host b.host z.cur (xs.map shape)) :
    Agreement k a b z held xs :=
  agreement k a b z held xs hz ((schedule_iff k a b z xs hz).mpr ok)

theorem schedule_finalized (k : Suite) (a b : Peer) (z : Context) (held : List Byte)
    (xs : List Event) (v : List Byte) (hz : Live k z)
    (ok : Scheduled k.p a.host b.host z.cur ((xs ++ [Event.chunk v true]).map shape)) :
    let calls := xs ++ [Event.chunk v true]
    ∃ ws t u, Live k u ∧ encryptLog k a z calls = some ⟨ws, t, u⟩ ∧
      decryptLog k b z held ws = some ⟨calls, t, u, held ++ plaintext calls, []⟩ :=
  finalized k a b z held xs v hz ((schedule_iff k a b z _ hz).mpr ok)

/-- This schedule is admitted on every build. The AAD survives framing,
the first payload stays held, and the next nonempty checkpoint releases both bytes. -/
theorem mixed_history (k : Suite) (a b : Peer) (s : Lanes) :
    let xs := [Event.aad [], .aad [7, 8], .chunk [9] false, .chunk [10] true]
    Agreement k a b (sampleStart s) [] xs ∧ policy [] xs = ([9, 10], []) ∧
      policy [] (xs.take 3) = ([], [9]) := by
  refine ⟨schedule_agreement k a b _ _ _ ?_ ?_, rfl, rfl⟩
  · exact ⟨by change 0 < 2^128; decide, by change 0 < 2^64 - 1; decide, (profile_bounds k.p).1⟩
  · have h1 : 1000 ≤ sizeMax a.host := by cases a.host <;> decide
    have h2 : 1000 ≤ sizeMax b.host := by cases b.host <;> decide
    have ht : tagBytes k.p ≤ 64 := by cases k.p <;> decide
    simp [Scheduled, shape, legal, afterCall, advance, sampleStart, charge]
    omega

/-- At the payload offset, the assembled wire bytes pass the receiver's
comparison exactly for the generated full tag. -/
theorem wire_check (k : Suite) (b : Peer) (z : Context) (ct code : List Byte)
    (h : allowed k b z (.chunk ct true) = true) :
    let wire := splitTag ct.length (ct ++ code)
    let r := receive k b z ⟨.chunk wire.1 true, wire.2⟩
    r = .disposed ↔ code ≠ expectedCode k z ct := by
  rw [split_tag]
  exact withheld _ _ _ _ _ h

/-- Apply the actual key slice, then run the matched schedule from that start.
    The stream and the two primitive functions are the same on both sides. -/
theorem initialized_agreement (k : Suite) (keyed : Pinned.Key → Lanes)
    (a b : Peer) (n : Nat) (xs : List Event) (h : n < 2^128)
    (ok : Scheduled k.p a.host b.host ⟨n, 0⟩ (xs.map shape)) :
    Agreement k a b (start k keyed n) [] xs :=
  schedule_agreement _ _ _ _ _ _ (start_live k keyed n h) ok

/-- Each profile admits both an unequal full tag after a pending prefix and
    a pair of successful nonempty checkpoints with persistent lanes. -/
theorem profiles (stream : Stream) (f : Perm) (a b : Peer) (s : Lanes) (old : List Byte) :
    FailedHistory ⟨.csx20, stream, f⟩ a b s old ∧
    SuccessiveHistory ⟨.csx20, stream, f⟩ a b s ∧
    FailedHistory ⟨.csx40, stream, f⟩ a b s old ∧
    SuccessiveHistory ⟨.csx40, stream, f⟩ a b s :=
  ⟨failed_history _ _ _ _ _, successive_history _ _ _ _, failed_history _ _ _ _ _,
    successive_history _ _ _ _⟩

end QRCS.CSX.Record

namespace QRCS.CSX
open Counter Record

/-- The fixed schedule determines a unique transcript parse. For every live
start and admitted history the two directions agree with frame replay.
Only verified checkpoints release held plaintext. A mismatched tag disposes
the context and leaves the current output intact. -/
theorem recordSemantics :
    (∀ (c : Cursor) (es : List Event),
      parseTranscript c (es.map shape) (transcript c es) = some es) ∧
    (∀ (c : Cursor) (schedule : List Shape) (xs : List Byte) (es : List Event),
      parseTranscript c schedule xs = some es ↔ es.map shape = schedule ∧ transcript c es = xs) ∧
    (∀ (c : Cursor) (es fs : List Event),
      es.map shape = fs.map shape →
      transcript c es = transcript c fs →
      es = fs) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (xs : List Byte),
      (allowed k b z (.aad xs) = true ↔ xs.length < 2^32) ∧
        frame z.cur (.aad []) = [] ∧ move k z (.aad []) = z ∧
        (xs ≠ [] → xs.length < 2^32 →
          frame z.cur (.aad xs) = xs ++ little 4 xs.length ∧
          decode (little 4 xs.length) = xs.length) ∧
        (2^32 ≤ xs.length → receive k b z ⟨.aad xs, []⟩ = .disposed)) ∧
    (∀ (v : Nat),
      List.ofFn (nonceBytes v) = little 16 v) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (ct : List Byte),
      Live k z →
      allowed k b z (.chunk ct true) = true →
        let x := Event.chunk ct true
        let u := stepCursor z.cur x
        frame z.cur x = little 16 z.cur.nonce ++ ct ++ suffix u ∧
          decode (little 16 z.cur.nonce) = z.cur.nonce ∧
          (suffix u).length = 8 ∧ decode (suffix u) = z.cur.total + ct.length) ∧
    (∀ (k : Suite) (z : Context) (x : Event),
      absorb k z x = feed k.p k.perm z.mac (frame z.cur x)) ∧
    (∀ (p : Profile) (f : Perm) (m : Mac) (xs : List Byte),
      m.buf.length < rate p →
      (feed p f m xs).buf.length = (m.buf.length + xs.length) % rate p) ∧
    (∀ (p : Profile) (f : Perm) (m : Mac) (xs : List Byte),
      m.buf.length < rate p →
      rate p ≤ m.buf.length + xs.length →
      feed p f m xs =
          feed p f ⟨mixBlock f m.lanes (m.buf ++ xs.take (rate p - m.buf.length)), []⟩
            (xs.drop (rate p - m.buf.length))) ∧
    (∀ (p : Profile),
      rate p = 72 ∧ tagBytes p = 64 ∧ rightBits p = [2, 0, 2]) ∧
    (∀ (p : Profile) (f : Perm) (m : Mac),
      m.buf.length < rate p →
      finish p f m = (tagPrefix p (retained p f m), ⟨retained p f m, []⟩) ∧
        (finish p f m).1.length = tagBytes p ∧
        (lastBlock p (prepareFinal p f m).buf).length = rate p) ∧
    (∀ (p : Profile) (f : Perm) (m : Mac) (i : Fin 64),
      m.buf.length < rate p →
      (finish p f m).1[i.val]? = some (retained p f m ⟨i.val, by omega⟩)) ∧
    (∀ (p : Profile) (f : Perm) (m : Mac),
      (m.buf.length + 3 = rate p → (prepareFinal p f m).buf = []) ∧
        (m.buf.length + 2 = rate p → (prepareFinal p f m).buf = [2]) ∧
        (m.buf.length + 1 = rate p → (prepareFinal p f m).buf = [0, 2])) ∧
    (∀ (p : Profile) (xs : List Byte),
      xs.length < rate p →
      (lastBlock p xs).length = rate p ∧
        (lastBlock p xs).take xs.length = xs ∧
        (lastBlock p xs)[rate p - 1]? = some (if xs.length + 1 = rate p then 0x84 else 0x80)) ∧
    (∀ (p : Profile) (xs : List Byte),
      (lastBlock p xs)[xs.length]? = some (if xs.length + 1 = rate p then 0x84 else 0x04)) ∧
    (∀ (d : Byte) (xs ys : List Byte),
      compareBytes d xs ys = 0 ↔ d = 0 ∧ xs = ys) ∧
    (∀ (p : Profile) (expected supplied : List Byte),
      expected.length = tagBytes p →
      supplied.length = tagBytes p →
      tagOK p expected supplied = decide (compareBytes 0 expected supplied = 0)) ∧
    (∀ (p : Profile) (expected cipher supplied : List Byte),
      expected.length = tagBytes p →
      (splitTag cipher.length (cipher ++ supplied)).1 = cipher ∧
          (tagOK p expected (splitTag cipher.length (cipher ++ supplied)).2 = true ↔
            supplied = expected)) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (ct code : List Byte),
      allowed k b z (.chunk ct true) = true →
        let wire := splitTag ct.length (ct ++ code)
        let r := receive k b z ⟨.chunk wire.1 true, wire.2⟩
        r = .disposed ↔ code ≠ expectedCode k z ct) ∧
    (∀ (k : Suite) (keyed : Pinned.Key → Lanes) (n : Nat),
      n < 2^128 →
      Live k (start k keyed n)) ∧
    (∀ (k : Suite) (a : Peer) (z : Context) (x : Event),
      Live k z →
      (allowed k a z x = true ↔ legal k.p a.host z.cur (shape x))) ∧
    (∀ (k : Suite) (a b : Peer) (z : Context) (xs : List Event),
      Live k z →
      (Fits k a b z xs ↔ Scheduled k.p a.host b.host z.cur (xs.map shape))) ∧
    (∀ (k : Suite) (a : Peer) (z : Context) (x : Event),
      Live k z →
      allowed k a z x = true →
      Live k (move k z x)) ∧
    (∀ (k : Suite) (a b : Peer) (z : Context) (x : Event),
      allowed k a z x = true →
      allowed k b z x = true →
      send k a z x = some (protect k a z x, move k z (protect k a z x).event) ∧
        receive k b z (protect k a z x) = .ok x (move k z (protect k a z x).event)) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (ct code old held : List Byte) (q : Bool),
      allowed k b z (.chunk ct q) = false →
        let r := receive k b z ⟨.chunk ct q, code⟩
        r = .denied z ∧ written old r = old ∧ deliver held r = ([], []) ∧
          send k b z (.chunk ct q) = none) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (ct code old held : List Byte),
      allowed k b z (.chunk ct true) = true →
      code ≠ expectedCode k z ct →
        let r := receive k b z ⟨.chunk ct true, code⟩
        r = .disposed ∧ written old r = old ∧ deliver held r = ([], [])) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (ct code : List Byte),
      allowed k b z (.chunk ct true) = true →
      (receive k b z ⟨.chunk ct true, code⟩ = .disposed ↔
          code ≠ expectedCode k z ct)) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (ct held : List Byte),
      allowed k b z (.chunk ct false) = true →
        let r := receive k b z ⟨.chunk ct false, []⟩
        let body := crypt (pad k.p k.stream) z.cur.nonce ct
        r = .ok (.chunk body false) (move k z (.chunk ct false)) ∧
          deliver held r = ([], held ++ body)) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (ct held : List Byte),
      Live k z →
      allowed k b z (.chunk ct true) = true →
        let x := Event.chunk ct true
        let r := receive k b z ⟨x, expectedCode k z ct⟩
        let body := crypt (pad k.p k.stream) z.cur.nonce ct
        let s := retained k.p k.perm (absorb k z x)
        expectedCode k z ct = tagPrefix k.p s ∧
          r = .ok (.chunk body true) ⟨stepCursor z.cur x, ⟨s, []⟩⟩ ∧
          deliver held r = (held ++ body, [])) ∧
    (∀ (held : List Byte) (xs : List Event),
      (policy held xs).1 ++ (policy held xs).2 = held ++ plaintext xs) ∧
    (∀ (held : List Byte) (xs : List Event) (v : List Byte),
      policy held (xs ++ [.chunk v true]) = (held ++ plaintext (xs ++ [.chunk v true]), [])) ∧
    (∀ (k : Suite) (a b : Peer) (z : Context) (held : List Byte) (xs : List Event),
      Live k z →
      Scheduled k.p a.host b.host z.cur (xs.map shape) →
      ∃ ws : List Packet,
        let ys := ws.map Packet.event
        let t := transcript z.cur ys
        let u := replay k z ys
        ys.map shape = xs.map shape ∧
        parseTranscript z.cur (xs.map shape) t = some ys ∧
        Live k u ∧
        encryptLog k a z xs = some ⟨ws, t, u⟩ ∧
        decryptLog k b z held ws = some ⟨xs, t, u, (policy held xs).1, (policy held xs).2⟩) ∧
    (∀ (k : Suite) (a b : Peer) (z : Context) (held : List Byte) (xs : List Event) (v : List Byte),
      Live k z →
      Scheduled k.p a.host b.host z.cur ((xs ++ [Event.chunk v true]).map shape) →
        let calls := xs ++ [Event.chunk v true]
        ∃ ws t u, Live k u ∧ encryptLog k a z calls = some ⟨ws, t, u⟩ ∧
          decryptLog k b z held ws = some ⟨calls, t, u, held ++ plaintext calls, []⟩) ∧
    (∀ (k : Suite) (a b : Peer) (s : Lanes),
        let xs := [Event.aad [], .aad [7, 8], .chunk [9] false, .chunk [10] true]
        Agreement k a b (sampleStart s) [] xs ∧ policy [] xs = ([9, 10], []) ∧
          policy [] (xs.take 3) = ([], [9])) ∧
    (∀ (k : Suite) (a b : Peer) (s : Lanes) (old : List Byte),
      FailedHistory k a b s old) ∧
    (∀ (k : Suite) (a b : Peer) (s : Lanes),
      SuccessiveHistory k a b s) ∧
    (∀ (k : Suite) (b : Peer) (s : Lanes) (old held : List Byte),
      ExhaustedHistory k b s old held) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (q : Bool) (code held old : List Byte),
        let r := receive k b z ⟨.chunk [] q, code⟩
        r = .denied z ∧ written old r = old ∧ deliver held r = ([], []) ∧
        send k b z (.chunk [] q) = none) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (held : List Byte) (ws tail : List Packet) (r : Received),
      decryptLog k b z held ws = some r →
        let next := runCaller k b r.last r.quarantine tail
        runCaller k b z held (ws ++ tail) = (r.released ++ next.1, next.2)) ∧
    (∀ (k : Suite) (b : Peer) (z : Context) (held : List Byte) (ws tail : List Packet) (r : Received) (ct code
      old : List Byte),
      decryptLog k b z held ws = some r →
      allowed k b r.last (.chunk ct true) = true →
      code ≠ expectedCode k r.last ct →
        let w : Packet := ⟨.chunk ct true, code⟩
        let fail := receive k b r.last w
        fail = .disposed ∧ written old fail = old ∧ deliver r.quarantine fail = ([], []) ∧
        runCaller k b z held (ws ++ w :: tail) = (r.released, none)) ∧
    (∀ (k : Suite) (keyed : Pinned.Key → Lanes) (a b : Peer) (n : Nat) (xs : List Event),
      n < 2^128 →
      Scheduled k.p a.host b.host ⟨n, 0⟩ (xs.map shape) →
      Agreement k a b (start k keyed n) [] xs) ∧
    (∀ (stream : Stream) (f : Perm) (a b : Peer) (s : Lanes) (old : List Byte),
      FailedHistory ⟨.csx20, stream, f⟩ a b s old ∧
        SuccessiveHistory ⟨.csx20, stream, f⟩ a b s ∧
        FailedHistory ⟨.csx40, stream, f⟩ a b s old ∧
        SuccessiveHistory ⟨.csx40, stream, f⟩ a b s) := by
  exact ⟨parse_transcript, parse_iff, transcript_injective, aad_rules, nonce_exact, frame_final,
    absorb_frame, feed_position, feed_split, tag_bits, finish_exact, tag_byte,
    finish_edges, last_exact, domain_exact, compare_zero, tagOK_full, split_verify,
    wire_check, start_live, entry_iff, schedule_iff, live_move, pair_step, early_reject,
    mismatch, withheld, nonfinal, checkpoint, conservation, checkpoint_flush,
    schedule_agreement, schedule_finalized, mixed_history, failed_history,
    successive_history, exhausted_history, empty_denied, continue_after,
    bad_after_prefix, initialized_agreement, profiles⟩

end QRCS.CSX
