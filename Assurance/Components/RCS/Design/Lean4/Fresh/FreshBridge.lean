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

import FreshInputs

/-! RCS-05. Relate the fresh finite-table interface to the RCS-04 call semantics. -/
set_option autoImplicit false
namespace QRCS.RCS.Fresh
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record
noncomputable section

/-- Process the local AAD calls in order, before the single finalized payload. -/
def aadApply (k : Suite) (z : Context) : List Bytes → Context
  | [] => z
  | x :: xs => aadApply k (move k z (.aad x)) xs

theorem aad_apply (k : Suite) (z : Context) (xs : List Bytes) :
    aadApply k z xs = ⟨z.cur, feed k.p k.perm z.mac (aadStream z.cur xs)⟩ := by
  induction xs generalizing z with
  | nil => rfl
  | cons x xs ih =>
    rw [aadApply, ih, move_eq]
    simp only [aadStream, List.map_cons, transcript, stepCursor, feed_append,
      replayStep, finalCall, Bool.false_eq_true, ↓reduceIte]

def freshSuite (p : Profile) (e : Family) (d : Domain) (m : Master p) : Suite :=
  ⟨p, seed p e d m, e.perm⟩

/-- Each header uses a new context, even when the payload is empty. -/
def freshState (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : Header) : Context :=
  let k := freshSuite p e d m
  aadApply k (start k (e.init e.perm) h.nonce) h.aad

theorem fresh_cursor (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : Header) :
    (freshState p e d m h).cur = ⟨h.nonce, 0⟩ := by
  simp only [freshState, aad_apply, start]

/-- All AAD calls pass admission. Their actual buffer position is below
the rate, so the final call passes the RCS-03 guard on either key layout. -/
theorem fresh_allowed (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : Header)
    (ct : Bytes) (a : Peer) (host : a.host = d.host) (legal : Legal p d h ct.length) :
    let k := freshSuite p e d m
    let z := freshState p e d m h
    (∀ u : Context, ∀ x ∈ h.aad, allowed k a u (.aad x) = true) ∧
      Live k z ∧ allowed k a z (.chunk ct true) = true := by
  let k := freshSuite p e d m
  let z := freshState p e d m h
  have cur : z.cur = ⟨h.nonce, 0⟩ := fresh_cursor _ _ _ _ _
  have live : Live k z := by
    have init := start_live k (e.init e.perm) h.nonce legal.1
    unfold z freshState
    rw [aad_apply]
    exact ⟨init.1, init.2.1, feed_valid _ _ _ _ init.2.2⟩
  refine ⟨fun _ x hx => decide_eq_true (legal.2.2.2.1 x hx), live, ?_⟩
  change allowed k a z (.chunk ct true) = true
  have cfg := initialized_ok a.host k.p a.vector
  rw [allowed, check_iff _ _ _ live.1, Permitted, ← state_iff, cfg.2, cur, host]
  obtain ⟨size, tag, bound⟩ := legal.2.2.2.2
  exact ⟨initialized_ok _ _ _ |>.1, live.2.2, by simpa using size, tag, bound⟩

/-- The tag on the bounded address is the complete code computed by RCS-04.
The only address projection used here is inside the byte budget. -/
theorem fresh_tag (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : Header)
    (ct : Bytes) (L : ℕ) (cap : volume h ct.length ≤ L) :
    List.ofFn (tagOracle p e (joint p e d m).2 (location L h ct)) =
      expectedCode (freshSuite p e d m) (freshState p e d m h) ct := by
  have enc : (encoded h ct).length ≤ L := by rw [encoded_length]; exact cap
  simp only [tagOracle, vector_exact _ _ (finish_length _ _ _), location,
    address_exact L _ enc, (joint_exact p e d m).2.1]
  simp only [encoding, feed_append,
    expectedCode, stamp, finalCall, ↓reduceIte, absorb_frame, freshState, aad_apply,
    start, freshSuite, frame, stepCursor, advance, Nat.zero_add]

private theorem same_word {n : ℕ} (x y : Word n) :
    List.ofFn x = List.ofFn y ↔ x = y := by
  refine ⟨fun h => ?_, congrArg List.ofFn⟩
  funext i
  have eq := congrArg (fun xs : Bytes => xs[i.val]?) h
  simpa only [List.getElem?_ofFn, dite_eq_left i.isLt, Option.some.injEq] using eq

/-- On an admitted delivery, the receiver disposes precisely on inequality
with the oracle reply. An equal tag releases the same plaintext as the block oracle. -/
theorem fresh_receive (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : Header)
    (ct : Bytes) (t : Tag p) (L : ℕ) (a : Peer) (host : a.host = d.host)
    (legal : Legal p d h ct.length) (cap : volume h ct.length ≤ L) :
    let k := freshSuite p e d m
    let z := freshState p e d m h
    let code := tagOracle p e (joint p e d m).2 (location L h ct)
    let r := receive k a z ⟨.chunk ct true, List.ofFn t⟩
    (r = .disposed ↔ t ≠ code) ∧
      (t = code → deliver [] r = (crypt (blockOracle p (joint p e d m).1) h.nonce ct, [])) := by
  have ok := (fresh_allowed p e d m h ct a host legal).2
  have tag := fresh_tag p e d m h ct L cap
  dsimp only
  constructor
  · rw [withheld _ _ _ _ _ ok.2, ← tag, ne_eq, same_word]
  · intro ht
    rw [ht, tag, (checkpoint _ _ _ ct [] ok.1 ok.2).2.2, fresh_cursor, List.nil_append,
      (joint_exact p e d m).2.2 a.vector]
    rfl

/-- The fresh sender computes the very same ciphertext and full tag as
the two real oracles, without recycling another record's final state. -/
theorem fresh_send (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : Header)
    (msg : Bytes) (L : ℕ) (a : Peer) (host : a.host = d.host)
    (legal : Legal p d h msg.length) (cap : volume h msg.length ≤ L) :
    let k := freshSuite p e d m
    let z := freshState p e d m h
    let ct := crypt (blockOracle p (joint p e d m).1) h.nonce msg
    let code := tagOracle p e (joint p e d m).2 (location L h ct)
    send k a z (.chunk msg true) =
      some (⟨.chunk ct true, List.ofFn code⟩, move k z (.chunk ct true)) := by
  have ok := (fresh_allowed p e d m h msg a host legal).2.2
  let ct := crypt (blockOracle p (joint p e d m).1) h.nonce msg
  have bound : volume h ct.length ≤ L := by
    rw [show ct.length = msg.length from crypt_length _ _ _]
    exact cap
  have tag := fresh_tag p e d m h ct L bound
  have tr : transform (freshSuite p e d m) a (freshState p e d m h).cur (.chunk msg true) =
      .chunk ct true := by
    simp only [transform, fresh_cursor, ct, (joint_exact p e d m).2.2 a.vector, freshSuite]
  unfold ct at tag tr
  simp only [send, ok, ↓reduceIte, protect, tr, tag, expectedCode]

end
end QRCS.RCS.Fresh
