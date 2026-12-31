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
import RecDecode

/-! RCS-04. Matched histories with arbitrary AAD, tails and checkpoint locations. -/

set_option autoImplicit false
namespace QRCS.RCS.Record
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter

/-- Only the entry guards of the two hosts are required. No tag equality,
recovery, or agreement of later states is an admission premise. -/
def Fits (k : Suite) (a b : Peer) (z : Context) : List Event → Prop
  | [] => True
  | x :: xs =>
    allowed k a z x = true ∧ allowed k b z x = true ∧
    Fits k a b (move k z (transform k a z.cur x)) xs

def replay (k : Suite) (z : Context) : List Event → Context
  | [] => z
  | x :: xs => replay k (replayStep k z x) xs

/-- The bytes released at each checkpoint, in order, and the remaining quarantine. -/
def policy (held : List Byte) : List Event → List Byte × List Byte
  | [] => ([], held)
  | x :: xs =>
    let rest := policy (pending held x) xs
    (publish held x ++ rest.1, rest.2)

def plaintext : List Event → List Byte
  | [] => []
  | .aad _ :: xs => plaintext xs
  | .chunk v _ :: xs => v ++ plaintext xs

theorem conservation (held : List Byte) (xs : List Event) :
    (policy held xs).1 ++ (policy held xs).2 = held ++ plaintext xs := by
  induction xs generalizing held with
  | nil => simp [policy, plaintext]
  | cons x xs ih =>
    simp only [policy, List.append_assoc, ih]
    cases x with
    | aad b => rfl
    | chunk v q => cases q <;> simp [plaintext, publish, pending, List.append_assoc]

theorem checkpoint_flush (held : List Byte) (xs : List Event) (v : List Byte) :
    policy held (xs ++ [.chunk v true]) = (held ++ plaintext (xs ++ [.chunk v true]), []) := by
  have last : (policy held (xs ++ [.chunk v true])).2 = [] := by
    induction xs generalizing held with
    | nil => rfl
    | cons x xs ih => exact ih (pending held x)
  have first := conservation held (xs ++ [.chunk v true])
  rw [last, List.append_nil] at first
  exact Prod.ext first last

structure Sent where
  packets : List Packet
  absorbed : List Byte
  last : Context

structure Received where
  raw : List Event
  absorbed : List Byte
  last : Context
  released : List Byte
  quarantine : List Byte

/-- These logs observe successful executions. The failing call itself is
classified by receive. A failed suffix does not undo earlier checkpoints. -/
def encryptLog (k : Suite) (a : Peer) (z : Context) : List Event → Option Sent
  | [] => some ⟨[], [], z⟩
  | x :: xs => do
    let (w, u) ← send k a z x
    let rest ← encryptLog k a u xs
    return ⟨w :: rest.packets, frame z.cur w.event ++ rest.absorbed, rest.last⟩

def decryptLog (k : Suite) (b : Peer) (z : Context) (held : List Byte) :
    List Packet → Option Received
  | [] => some ⟨[], [], z, [], held⟩
  | w :: ws =>
    match receive k b z w with
    | .ok raw u => do
      let d := deliver held (.ok raw u)
      let rest ← decryptLog k b u d.2 ws
      return ⟨raw :: rest.raw, frame z.cur w.event ++ rest.absorbed,
        rest.last, d.1 ++ rest.released, rest.quarantine⟩
    | _ => none

/-- The same transcript and the same full state are obtained independently
in both directions, and by replaying the authenticated frames. -/
def Agreement (k : Suite) (a b : Peer) (z : Context) (held : List Byte)
    (xs : List Event) : Prop :=
  ∃ ws : List Packet,
    let ys := ws.map Packet.event
    let t := transcript z.cur ys
    let u := replay k z ys
    ys.map shape = xs.map shape ∧
    parseTranscript z.cur (xs.map shape) t = some ys ∧
    Live k u ∧
    encryptLog k a z xs = some ⟨ws, t, u⟩ ∧
    decryptLog k b z held ws = some ⟨xs, t, u, (policy held xs).1, (policy held xs).2⟩

theorem agreement (k : Suite) (a b : Peer) (z : Context) (held : List Byte)
    (xs : List Event) (hz : Live k z) (ok : Fits k a b z xs) :
    Agreement k a b z held xs := by
  induction xs generalizing z held with
  | nil => exact ⟨[], rfl, parse_transcript z.cur [], hz, rfl, rfl⟩
  | cons x xs ih =>
    rw [Fits] at ok
    let w := protect k a z x
    let u := move k z w.event
    have step := pair_step k a b z x ok.1 ok.2.1
    have hu : Live k u := live_move k a z w.event hz
      ((same_check k a a z x).trans ok.1)
    obtain ⟨ws, hs, _, hv, enc, dec⟩ := ih u (pending held x) hu ok.2.2
    have sh : ((w :: ws).map Packet.event).map shape = (x :: xs).map shape := by
      rw [List.map_cons, List.map_cons, hs, List.map_cons]
      exact congrArg (· :: xs.map shape) (same_shape k a z.cur x)
    have ru : replayStep k z w.event = u := (move_eq k z w.event).symm
    refine ⟨w :: ws, sh, ?_, ?_, ?_, ?_⟩
    · rw [← sh, parse_transcript]
    · rw [List.map_cons, replay, ru]
      exact hv
    · rw [encryptLog, step.1]
      change (encryptLog k a u xs).bind _ = _
      rw [enc, List.map_cons, replay, ru]
      rfl
    · rw [decryptLog, show receive k b z w = .ok x u from step.2]
      change (decryptLog k b u (pending held x) ws).bind _ = _
      rw [dec, List.map_cons, replay, ru]
      rfl

/-- The final checkpoint releases the full recovered payload, including
any previously held prefix. There are no unauthenticated bytes left. -/
theorem finalized (k : Suite) (a b : Peer) (z : Context) (held : List Byte)
    (xs : List Event) (v : List Byte) (hz : Live k z)
    (ok : Fits k a b z (xs ++ [.chunk v true])) :
    let calls := xs ++ [Event.chunk v true]
    ∃ ws t u, Live k u ∧ encryptLog k a z calls = some ⟨ws, t, u⟩ ∧
      decryptLog k b z held ws = some ⟨calls, t, u, held ++ plaintext calls, []⟩ := by
  obtain ⟨ws, _, _, hv, enc, dec⟩ := agreement k a b z held _ hz ok
  rw [checkpoint_flush] at dec
  exact ⟨ws, _, _, hv, enc, dec⟩

end QRCS.RCS.Record
