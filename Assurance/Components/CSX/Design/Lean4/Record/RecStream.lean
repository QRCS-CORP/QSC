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

import Std

/-! CSX-04. Required CSX-03 stream and admission dependencies. -/

set_option autoImplicit false

namespace QRCS.CSX.Counter.Pinned

-- Core/CsxMix.lean

abbrev Word := BitVec 64

abbrev State := Fin 16 → Word

abbrev Octet := BitVec 8

def change (d a : Fin 16) (f : Word → Word → Word) (s : State) : State :=
  fun i => if i = d then f (s d) (s a) else s i

-- Core/CsxScalar.lean

inductive Op where
  | add (dst src : Fin 16)
  | turn (dst src : Fin 16) (r : Nat)
  deriving DecidableEq

def shiftOr (x : Word) (r : Nat) : Word := (x <<< r) ||| (x >>> (64 - r))

def writeOp (s : State) : Op → State
  | .add d a => change d a (fun x y => x + y) s
  | .turn d a r => change d a (fun x y => shiftOr (x ^^^ y) r) s

def run (ops : List Op) (s : State) := ops.foldl writeOp s

-- Core/CsxSchedule.lean

def schedule : List Op :=
  [.add 0 4, .turn 12 0 38, .add 8 12, .turn 4 8 19,
   .add 0 4, .turn 12 0 10, .add 8 12, .turn 4 8 55,
   .add 1 5, .turn 13 1 33, .add 9 13, .turn 5 9 4,
   .add 1 5, .turn 13 1 51, .add 9 13, .turn 5 9 13,
   .add 2 6, .turn 14 2 16, .add 10 14, .turn 6 10 34,
   .add 2 6, .turn 14 2 56, .add 10 14, .turn 6 10 51,
   .add 3 7, .turn 15 3 4, .add 11 15, .turn 7 11 53,
   .add 3 7, .turn 15 3 42, .add 11 15, .turn 7 11 41,
   .add 0 5, .turn 15 0 34, .add 10 15, .turn 5 10 41,
   .add 0 5, .turn 15 0 59, .add 10 15, .turn 5 10 17,
   .add 1 6, .turn 12 1 23, .add 11 12, .turn 6 11 31,
   .add 1 6, .turn 12 1 37, .add 11 12, .turn 6 11 20,
   .add 2 7, .turn 13 2 31, .add 8 13, .turn 7 8 44,
   .add 2 7, .turn 13 2 47, .add 8 13, .turn 7 8 46,
   .add 3 4, .turn 14 3 12, .add 9 14, .turn 4 9 47,
   .add 3 4, .turn 14 3 44, .add 9 14, .turn 4 9 30]

-- Core/CsxProfile.lean

inductive Profile where
  | csx20
  | csx40
  deriving DecidableEq

def rounds : Profile → Nat
  | .csx20 => 20
  | .csx40 => 40

def iterations (p : Profile) := rounds p / 2

def loop : Nat → Nat → State → Nat × State
  | 0, ctr, s => (ctr, s)
  | n + 1, ctr, s =>
    if ctr = 0 then (ctr, s) else loop n (ctr - 2) (run schedule s)

def core (p : Profile) (s : State) := (loop (iterations p) (rounds p) s).2

-- Core/CsxBytes.lean

def leByte (w : Word) (b : Fin 8) : Octet :=
  (w >>> (8 * b.val)).setWidth 8

def leWord (w : Word) : List Octet := List.ofFn (leByte w)

def serialize (s : State) : List Octet := (List.ofFn s).flatMap leWord

-- Core/CsxOutput.lean

def outputWords (p : Profile) (s : State) : State := fun i => core p s i + s i

def outputBlock (p : Profile) (s : State) : List Octet := serialize (outputWords p s)

-- Keys/CsxLoad.lean

abbrev Key := Fin 64 → Octet

abbrev Nonce := Fin 16 → Octet

def codeBytes : List Octet :=
  [67, 83, 88, 53, 49, 50, 32, 75, 77, 65, 67, 32, 97, 117, 116, 104,
   101, 110, 116, 105, 99, 97, 116, 105, 111, 110, 32, 118, 101, 114, 46, 32,
   49, 99, 32, 67, 69, 88, 43, 43, 32, 108, 105, 98, 114, 97, 114, 121]

def csxInfo (i : Fin 48) : Octet := codeBytes[i.val]'i.isLt

def loadLE (x : Fin 8 → Octet) : Word :=
  (x 0).setWidth 64 ||| ((x 1).setWidth 64 <<< 8) |||
    ((x 2).setWidth 64 <<< 16) ||| ((x 3).setWidth 64 <<< 24) |||
    ((x 4).setWidth 64 <<< 32) ||| ((x 5).setWidth 64 <<< 40) |||
    ((x 6).setWidth 64 <<< 48) ||| ((x 7).setWidth 64 <<< 56)

def loadSource (k : Key) (nonce : Nonce) (i : Fin 16) (b : Fin 8) : Octet :=
  if h₀ : i.val < 8 then k ⟨8 * i.val + b.val, by omega⟩
  else if h₁ : i.val < 12 then csxInfo ⟨8 * (i.val - 8) + b.val, by omega⟩
  else if h₂ : i.val < 14 then nonce ⟨8 * (i.val - 12) + b.val, by omega⟩
  else csxInfo ⟨32 + 8 * (i.val - 14) + b.val, by omega⟩

def loadKey (k : Key) (nonce : Nonce) : State := fun i => loadLE (loadSource k nonce i)

-- Keys/CsxSqueeze.lean

abbrev Octets := Nat → Octet

def atOffset (s : Octets) (offset : Nat) : Key := fun i => s (offset + i.val)

end QRCS.CSX.Counter.Pinned

namespace QRCS.CSX.Counter

/-- The quotient and remainder expression in csx_transform_valid. -/
def charge (n : Nat) : Nat := n / 128 + if n % 128 = 0 then 0 else 1

theorem charge_ceil (n : Nat) : charge n = (n + 127) / 128 := by
  unfold charge
  split <;> omega

theorem charge_le (n : Nat) : charge n ≤ n := by
  rw [charge_ceil]
  omega

abbrev Word := BitVec 64
abbrev Byte := BitVec 8
abbrev Block := Fin 128 → Byte

inductive Host where
  | w32
  | w64

def sizeMax : Host → Nat
  | .w32 => 2^32 - 1
  | .w64 => 2^64 - 1

/-- Unsigned counter value and total payload bytes on entry. -/
structure Cursor where
  nonce : Nat
  total : Nat

/-- Payload size, checkpoint flag and observed KMAC position at entry. -/
structure Request where
  n : Nat
  checkpoint : Bool
  position : Nat

def advance (c : Cursor) (a : Request) : Cursor :=
  ⟨c.nonce + charge a.n, c.total + a.n⟩

def space (a : Request) : Nat := a.n + if a.checkpoint then 64 else 0

/-- The size_t domain and the authenticated csx_transform_valid guards. The counter
    words at state[12] and state[13] are the low and high limbs of c.nonce.
    The ordinary transform fixes checkpoint to true. The extended call passes its flag. -/
def check (h : Host) (c : Cursor) (a : Request) : Bool :=
  decide (a.n ≤ sizeMax h ∧ a.n ≠ 0 ∧ a.n < 2^64 - 1 - c.total ∧
    a.position < 72 ∧ (a.checkpoint = false ∨ a.n ≤ sizeMax h - 64) ∧
    (c.nonce / 2^64 ≠ 2^64 - 1 ∨ charge a.n ≤ 2^64 - 1 - c.nonce % 2^64))

/-- Public arithmetic contract. A represented successor is required after the last block. -/
def Permitted (h : Host) (c : Cursor) (a : Request) : Prop :=
  0 < a.n ∧ a.position < 72 ∧ c.total + a.n < 2^64 - 1 ∧
  space a ≤ sizeMax h ∧ c.nonce + charge a.n < 2^128

/-- The cumulative count reserves UINT64_MAX as a terminal sentinel. -/
theorem byte_limit (t n : Nat) : n < 2^64 - 1 - t ↔ t + n < 2^64 - 1 := by omega

/-- The quotient, tail bit and sum fit in uint64_t on either size_t domain. -/
theorem charge_fits (h : Host) (n : Nat) (hn : n ≤ sizeMax h) : charge n < 2^64 := by
  have small := charge_le n
  have top : sizeMax h < 2^64 := by cases h <;> decide
  omega

/-- Subtracting 64 before comparing is equivalent to fitting the full ciphertext. -/
theorem space_iff (h : Host) (a : Request) :
    (a.n ≤ sizeMax h ∧ (a.checkpoint = false ∨ a.n ≤ sizeMax h - 64)) ↔
      space a ≤ sizeMax h := by
  have cap : 64 ≤ sizeMax h := by cases h <;> decide
  unfold space
  cases hf : a.checkpoint <;> simp <;> omega

/-- A single call can carry at most once. A carry out of the high word is forbidden. -/
theorem guard_blocks (v k : Nat) (hv : v < 2^128) (hk : k < 2^64) :
    (v / 2^64 ≠ 2^64 - 1 ∨ k ≤ 2^64 - 1 - v % 2^64) ↔ v + k < 2^128 := by
  omega

theorem check_iff (h : Host) (c : Cursor) (a : Request) (hv : c.nonce < 2^128) :
    check h c a = true ↔ Permitted h c a := by
  rw [check, decide_eq_true_iff, byte_limit, Permitted]
  constructor
  · rintro ⟨hn, nz, total, pos, tag, ctr⟩
    exact ⟨Nat.pos_of_ne_zero nz, pos, total, (space_iff h a).mp ⟨hn, tag⟩,
      (guard_blocks _ _ hv (charge_fits h _ hn)).mp ctr⟩
  · rintro ⟨nz, pos, total, room, endOk⟩
    obtain ⟨hn, tag⟩ := (space_iff h a).mpr room
    exact ⟨hn, Nat.ne_of_gt nz, total, pos, tag,
      (guard_blocks _ _ hv (charge_fits h _ hn)).mpr endOk⟩

structure Draw where
  data : List Byte
  trace : List Nat
  next : Nat

/-- Use the current counter, consume at most 128 bytes, then advance once.
The internal base case makes no further request. A final partial block discards its suffix. -/
def draw (P : Nat → Block) (start n : Nat) : Draw :=
  if n = 0 then ⟨[], [], start⟩
  else
    let rest := draw P (start + 1) (n - 128)
    ⟨(List.ofFn (P start)).take n ++ rest.data, start :: rest.trace, rest.next⟩
termination_by n
decreasing_by omega

private theorem charge_step (n : Nat) (hn : n ≠ 0) :
    charge n = charge (n - 128) + 1 := by
  rw [charge_ceil, charge_ceil]
  omega

/-- The counter trace consists exactly of consecutive block inputs starting at start. -/
theorem draw_spec (P : Nat → Block) (start n : Nat) :
    (draw P start n).data.length = n ∧
    (draw P start n).trace = List.range' start (charge n) ∧
    (draw P start n).trace.length = charge n ∧
    (draw P start n).next = start + charge n := by
  induction n using Nat.strongRecOn generalizing start with
  | ind n ih =>
    rw [draw]
    split
    · subst n
      simp [charge]
    · rename_i hn
      obtain ⟨len, trace, count, next⟩ := ih (n - 128) (by omega) (start + 1)
      dsimp only
      rw [List.length_append, List.length_take, List.length_ofFn, len, List.length_cons,
        count, trace, next, charge_step n hn, List.range'_succ]
      exact ⟨by omega, rfl, rfl, by omega⟩

def crypt (P : Nat → Block) (start : Nat) (xs : List Byte) : List Byte :=
  List.zipWith (fun x y => x ^^^ y) xs (draw P start xs.length).data

theorem crypt_length (P : Nat → Block) (start : Nat) (xs : List Byte) :
    (crypt P start xs).length = xs.length := by
  rw [crypt, List.length_zipWith, (draw_spec P start xs.length).1, Nat.min_self]

/-- Matching initial counters and matching pad functions recover the entire input. -/
theorem crypt_twice (P : Nat → Block) (start : Nat) (xs : List Byte) :
    crypt P start (crypt P start xs) = xs := by
  apply List.ext_getElem
  · rw [crypt_length, crypt_length]
  · intro i _ _
    simp only [crypt, List.getElem_zipWith, List.length_zipWith, (draw_spec _ _ _).1,
      Nat.min_self, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

def nonceBytes (v : Nat) (j : Fin 16) : Byte :=
  let limb := if j.val < 8 then v else v / 2^64
  Pinned.leByte (BitVec.ofNat 64 limb) ⟨j.val % 8, by omega⟩

def inputState (s : Pinned.Octets) (v : Nat) : Pinned.State :=
  Pinned.loadKey (Pinned.atOffset s 0) (nonceBytes v)

private theorem output_size (p : Pinned.Profile) (s : Pinned.State) :
    (Pinned.outputBlock p s).length = 128 := by
  rw [Pinned.outputBlock, Pinned.serialize, List.length_flatMap]
  simp [Pinned.leWord]

def pad (p : Pinned.Profile) (s : Pinned.Octets) (v : Nat) : Block :=
  fun j => (Pinned.outputBlock p (inputState s v))[j.val]'(by rw [output_size]; exact j.isLt)

end QRCS.CSX.Counter
