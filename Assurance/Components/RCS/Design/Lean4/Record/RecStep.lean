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

import RecState
import RecTag
import RecFinish

/-! RCS-04. Direction-specific call order and caller-owned plaintext quarantine. -/

set_option autoImplicit false
namespace QRCS.RCS.Record
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter

/-- Packet fields are split at the scheduled payload length. For AAD the
event represents the same local input to both peers. -/
structure Packet where
  event : Event
  code : List Byte

/-- Encryption transforms first. Only the ciphertext enters the MAC. -/
def protect (k : Suite) (a : Peer) (z : Context) (x : Event) : Packet :=
  let y := transform k a z.cur x
  ⟨y, (stamp k z y).1⟩

def send (k : Suite) (a : Peer) (z : Context) (x : Event) : Option (Packet × Context) :=
  if allowed k a z x then
    let w := protect k a z x
    some (w, move k z w.event)
  else none

/-- The output field represents a successful API call. AAD has no output buffer.
A preflight failure keeps the previous live context. A mismatch removes it. -/
inductive Trial where
  | ok (raw : Event) (next : Context)
  | denied (unchanged : Context)
  | disposed

def written (old : List Byte) : Trial → List Byte
  | .ok (.chunk b _) _ => b
  | _ => old

def expectedCode (k : Suite) (z : Context) (b : List Byte) :=
  (stamp k z (.chunk b true)).1

theorem code_length (k : Suite) (z : Context) (b : List Byte) :
    (expectedCode k z b).length = tagBytes k.p :=
  finish_length _ _ _

def verify (k : Suite) (z : Context) (w : Packet) : Bool :=
  if finalCall w.event then tagOK k.p (stamp k z w.event).1 w.code else true

/-- Only a successful verification reaches the final payload transform. -/
def receive (k : Suite) (b : Peer) (z : Context) (w : Packet) : Trial :=
  if allowed k b z w.event then
    if verify k z w then .ok (transform k b z.cur w.event) (move k z w.event)
    else .disposed
  else
    match w.event with
    | .aad _ => .disposed
    | .chunk _ _ => .denied z

/-- Caller policy for plaintext returned to the API boundary. -/
def publish (held : List Byte) : Event → List Byte
  | .chunk b true => held ++ b
  | _ => []

def pending (held : List Byte) : Event → List Byte
  | .aad _ => held
  | .chunk b false => held ++ b
  | .chunk _ true => []

/-- The first field is newly released plaintext. The second is the next
quarantine. This caller drops pending data on either kind of failure. -/
def deliver (held : List Byte) : Trial → List Byte × List Byte
  | .ok x _ => (publish held x, pending held x)
  | _ => ([], [])

theorem honest_code (k : Suite) (z : Context) (x : Event) :
    verify k z ⟨x, (stamp k z x).1⟩ = true := by
  unfold verify
  dsimp only
  split
  · rename_i yes
    apply (tagOK_iff _ _ _ ?_).mpr rfl
    rw [stamp, ite_eq_left yes]
    exact finish_length _ _ _
  · rfl

theorem pair_step (k : Suite) (a b : Peer) (z : Context) (x : Event)
    (ha : allowed k a z x = true) (hb : allowed k b z x = true) :
    send k a z x = some (protect k a z x, move k z (protect k a z x).event) ∧
    receive k b z (protect k a z x) = .ok x (move k z (protect k a z x).event) := by
  constructor
  · simp only [send, ha, ↓reduceIte]
  · simp only [receive, protect, same_check, hb, honest_code, ↓reduceIte, reverse_transform]

theorem early_reject (k : Suite) (b : Peer) (z : Context) (ct code old held : List Byte)
    (q : Bool) (h : allowed k b z (.chunk ct q) = false) :
    let r := receive k b z ⟨.chunk ct q, code⟩
    r = .denied z ∧ written old r = old ∧ deliver held r = ([], []) ∧
      send k b z (.chunk ct q) = none := by
  simp [receive, h, send, written, deliver]

theorem mismatch (k : Suite) (b : Peer) (z : Context) (ct code old held : List Byte)
    (h : allowed k b z (.chunk ct true) = true) (bad : code ≠ expectedCode k z ct) :
    let r := receive k b z ⟨.chunk ct true, code⟩
    r = .disposed ∧ written old r = old ∧ deliver held r = ([], []) := by
  have no := (tagOK_false _ _ code (code_length k z ct)).mpr bad
  unfold expectedCode at no
  simp [receive, h, verify, finalCall, no, written, deliver]

theorem withheld (k : Suite) (b : Peer) (z : Context) (ct code : List Byte)
    (h : allowed k b z (.chunk ct true) = true) :
    receive k b z ⟨.chunk ct true, code⟩ = .disposed ↔
      code ≠ expectedCode k z ct := by
  by_cases bad : code ≠ expectedCode k z ct
  · exact iff_of_true (mismatch k b z ct code [] [] h bad).1 bad
  · have yes := (tagOK_iff _ _ code (code_length k z ct)).mpr (Classical.byContradiction bad)
    unfold expectedCode at yes
    simp [receive, h, verify, finalCall, yes, bad]

theorem nonfinal (k : Suite) (b : Peer) (z : Context) (ct held : List Byte)
    (h : allowed k b z (.chunk ct false) = true) :
    let r := receive k b z ⟨.chunk ct false, []⟩
    let body := crypt (pad k.p k.stream b.vector) z.cur.nonce ct
    r = .ok (.chunk body false) (move k z (.chunk ct false)) ∧
      deliver held r = ([], held ++ body) := by
  simp [receive, h, verify, finalCall, transform, deliver, publish, pending]

theorem checkpoint (k : Suite) (b : Peer) (z : Context) (ct held : List Byte)
    (hz : Live k z) (h : allowed k b z (.chunk ct true) = true) :
    let x := Event.chunk ct true
    let r := receive k b z ⟨x, expectedCode k z ct⟩
    let body := crypt (pad k.p k.stream b.vector) z.cur.nonce ct
    let s := retained k.p k.perm (absorb k z x)
    expectedCode k z ct = tagPrefix k.p s ∧
      r = .ok (.chunk body true) ⟨stepCursor z.cur x, ⟨s, []⟩⟩ ∧
      deliver held r = (held ++ body, []) := by
  have hm : (absorb k z (.chunk ct true)).buf.length < rate k.p := by
    rw [absorb_frame]
    exact feed_valid _ _ _ _ hz.2.2
  have yes := honest_code k z (.chunk ct true)
  have eq := (finish_exact k.p k.perm _ hm).1
  simp only [expectedCode, receive, h, yes, ↓reduceIte, transform]
  simp only [move, stamp, finalCall, ↓reduceIte, eq, deliver, publish, pending, and_self]

end QRCS.RCS.Record
