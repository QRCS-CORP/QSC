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

import CtrGuard
import CtrPad

/-! RCS-03. Sequential counter-mode calls. A checkpoint flag affects
admission and tag space, never the number of counter blocks consumed. -/

set_option autoImplicit false
namespace QRCS.RCS.Counter
open QRCS.RCS.Model

/-- One payload with the call's checkpoint flag and observed KMAC entry
position. The input excludes the tag. Authentication is outside this layer. -/
structure Chunk where
  body : List Byte
  checkpoint : Bool
  position : Nat

def request (x : Chunk) : Request := ⟨x.body.length, x.checkpoint, x.position⟩

def consumed (xs : List Chunk) := (xs.map (fun x => charge x.body.length)).sum
def payload (xs : List Chunk) := (xs.map (fun x => x.body.length)).sum

/-- The resource contract must hold separately at each call's entry. -/
def Admitted (e : Env) (c : Cursor) : List Chunk → Prop
  | [] => True
  | x :: xs => Permitted e c (request x) ∧ Admitted e (advance c (request x)) xs

/-- XOR never changes the public shape. -/
def applyChunk (P : Nat → Block) (v : Nat) (x : Chunk) : Chunk :=
  {x with body := crypt P v x.body}

theorem request_same (P : Nat → Block) (v : Nat) (x : Chunk) :
    request (applyChunk P v x) = request x := by
  simp only [request, applyChunk, crypt_length]

theorem twice (P : Nat → Block) (v : Nat) (x : Chunk) :
    applyChunk P v (applyChunk P v x) = x := by
  simp only [applyChunk, crypt_twice]

structure Report where
  output : List Chunk
  trace : List Nat
  finish : Cursor

/-- Record the current output and the actual pad loop's inputs in call order. -/
def prepend (P : Nat → Block) (c : Cursor) (x : Chunk) (tail : Report) : Report :=
  ⟨applyChunk P c.nonce x :: tail.output,
   (draw P c.nonce x.body.length).trace ++ tail.trace, tail.finish⟩

/-- Each call validates before use. None means the schedule stopped at a
rejected call. It makes no rollback claim for earlier successful calls. -/
def execute (e : Env) (P : Nat → Block) (c : Cursor) : List Chunk → Option Report
  | [] => some ⟨[], [], c⟩
  | x :: xs =>
    if check e c (request x) then
      (execute e P (advance c (request x)) xs).map (prepend P c x)
    else none

theorem admitted_iff (e : Env) (P : Nat → Block) (c : Cursor) (xs : List Chunk)
    (hv : c.nonce < 2^256) :
    execute e P c xs ≠ none ↔ Admitted e c xs := by
  induction xs generalizing c with
  | nil => simp [execute, Admitted]
  | cons x xs ih =>
    rw [execute, Admitted]
    by_cases h : check e c (request x) = true
    · have ok := (check_iff _ _ _ hv).mp h
      rw [ite_eq_left h, ne_eq, Option.map_eq_none_iff, ← ne_eq,
        ih _ ok.2.2.2.2, and_iff_right ok]
    · have bad := mt (check_iff _ _ _ hv).mpr h
      simp [h, bad]

/-- Recovery uses the same incoming counter for each matching call.
The recorded output, trace and final cursor are all recovered together. -/
theorem execute_exact (e : Env) (P : Nat → Block) (c : Cursor) (xs : List Chunk)
    (hv : c.nonce < 2^256) (ok : Admitted e c xs) :
    ∃ out : List Chunk, out.map request = xs.map request ∧
      execute e P c xs = some ⟨out, List.range' c.nonce (consumed xs),
        ⟨c.nonce + consumed xs, c.total + payload xs⟩⟩ ∧
      execute e P c out = some ⟨xs, List.range' c.nonce (consumed xs),
        ⟨c.nonce + consumed xs, c.total + payload xs⟩⟩ := by
  induction xs generalizing c with
  | nil => exact ⟨[], rfl, rfl, rfl⟩
  | cons x xs ih =>
    obtain ⟨guard, tail⟩ := (show Permitted e c (request x) ∧
        Admitted e (advance c (request x)) xs from ok)
    have yes := (check_iff _ _ _ hv).mpr guard
    obtain ⟨out, shape, fwd, rev⟩ := ih (advance c (request x)) guard.2.2.2.2 tail
    refine ⟨applyChunk P c.nonce x :: out, ?_, ?_, ?_⟩
    · rw [List.map_cons, request_same, shape, List.map_cons]
    · rw [execute, ite_eq_left yes, fwd, Option.map_some]
      simp only [prepend, (draw_spec _ _ _).2.1, advance, request,
        List.range'_append_1, consumed, payload, List.map_cons, List.sum_cons, Nat.add_assoc]
    · rw [execute, request_same, ite_eq_left yes, rev, Option.map_some]
      simp only [prepend, (draw_spec _ _ _).2.1, applyChunk, crypt_length, crypt_twice,
        advance, request, List.range'_append_1, consumed, payload, List.map_cons, List.sum_cons,
        Nat.add_assoc]

end QRCS.RCS.Counter
