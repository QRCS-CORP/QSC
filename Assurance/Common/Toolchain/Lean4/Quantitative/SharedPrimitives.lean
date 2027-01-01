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

import Mathlib.Algebra.Order.Field.Rat

/-! QSA-LEAN-05. Typed interfaces to one public family of functions.
An address describes the complete input. Requested XOF length is not part of it.
This signature specifies consistency. It supplies no distribution on the rows. -/
set_option autoImplicit false
namespace QRCS.Quantitative

abbrev Word (n : ℕ) := Fin n → UInt8
abbrev Frame := List UInt8

inductive Cipher where
  | r14 | r22 | r21 | r30 | c20 | c40
  deriving DecidableEq

inductive Seed where
  | s256 | s512
  deriving DecidableEq

def seedBytes : Seed → ℕ
  | .s256 => 32
  | .s512 => 64

def rate : Seed → ℕ
  | .s256 => 136
  | .s512 => 72

def keyBytes : Cipher → ℕ
  | .r14 | .r22 => 32
  | _ => 64

def rounds : Cipher → ℕ
  | .r14 => 14
  | .r22 => 22
  | .r21 => 21
  | .r30 => 30
  | .c20 => 20
  | .c40 => 40

def material : Cipher → ℕ
  | .c20 | .c40 => 64
  | p => 32 * (rounds p + 1)

def offset : Cipher → ℕ
  | .r14 => 544
  | .r22 => 816
  | .r21 => 720
  | .r30 => 1008
  | .c20 | .c40 => 72

/-- Parameters already normalized by the construction. -/
def Name : Cipher → Type
  | .c20 | .c40 => Word 14
  | _ => List UInt8

/-- The SCB arguments are the encoded addresses of the frozen seed model.
Both fill and output use shake. There is no role or output length field. -/
inductive Address where
  | joint (master nonce : Word 32) (info : Frame)
  | derive (p : Cipher) (master : Word (keyBytes p)) (name : Name p)
  | cshake (p : Seed) (input : Frame)
  | sha3 (p : Seed) (input : Frame)
  | shake (p : Seed) (input : Frame)

abbrev Environment := Address → ℕ → UInt8

def takeRow (E : Environment) (a : Address) (n : ℕ) : Word n := fun i => E a i.val

def digest (E : Environment) (p : Seed) (data : Frame) : Word (seedBytes p) :=
  takeRow E (.sha3 p data) (seedBytes p)

def qmacPair (E : Environment) (k n : Word 32) (info : Frame) : Word 32 × Word 32 :=
  (takeRow E (.joint k n info) 32, fun j => E (.joint k n info) (32 + j.val))

def splitKeys (E : Environment) (p : Cipher) (k : Word (keyBytes p)) (name : Name p) :
    Word (material p) × Word (keyBytes p) :=
  (takeRow E (.derive p k name) (material p),
    fun j => E (.derive p k name) (offset p + j.val))

/-- An RCS key selects a permutation. CSX exposes only the post-feed-forward function. -/
structure BlockPermutation where
  forward : Word 32 → Word 32
  inverse : Word 32 → Word 32
  left : ∀ x, inverse (forward x) = x
  right : ∀ x, forward (inverse x) = x

def BlockInterface : Cipher → Type
  | .c20 | .c40 => Word 16 → Word 128
  | _ => BlockPermutation

abbrev CipherFamily (p : Cipher) := Word (material p) → BlockInterface p

/-- A frame is the already encoded interval ending at one checkpoint.
The returned state includes the lanes after squeezing. -/
structure Machine (p : Cipher) where
  State : Type
  start : Word (keyBytes p) → State
  finish : State → Frame → Word (keyBytes p) × State

def freshTag (p : Cipher) (M : Machine p) (k : Word (keyBytes p)) (x : Frame) :=
  (M.finish (M.start k) x).1

def resume (p : Cipher) (M : Machine p) (s : M.State) : List Frame → M.State
  | [] => s
  | x :: xs => resume p M (M.finish s x).2 xs

def onlineTag (p : Cipher) (M : Machine p) (k : Word (keyBytes p))
    (past : List Frame) (x : Frame) :=
  (M.finish (resume p M (M.start k) past) x).1

private theorem resume_append (p : Cipher) (M : Machine p) (s : M.State)
    (xs ys : List Frame) :
    resume p M s (xs ++ ys) = resume p M (resume p M s xs) ys := by
  induction xs generalizing s with
  | nil => rfl
  | cons x xs ih => exact ih (M.finish s x).2

/-- Coherent prefixes, joint extraction and state continuation for all profiles. -/
theorem primitiveSpec :
    (∀ (E : Environment) (a : Address) (m n : ℕ) (h : m ≤ n) (i : Fin m),
      takeRow E a m i = takeRow E a n (Fin.castLE h i)) ∧
    (∀ (p : Cipher) (E : Environment) (k : Word (keyBytes p)) (name : Name p)
      (i : Fin (material p)) (j : Fin (keyBytes p)),
      i.val < offset p + j.val ∧
      (splitKeys E p k name).1 i = E (.derive p k name) i.val ∧
      (splitKeys E p k name).2 j = E (.derive p k name) (offset p + j.val)) ∧
    (∀ (E : Environment) (k n : Word 32) (info : List UInt8) (i j : Fin 32),
      i.val < 32 + j.val ∧ (qmacPair E k n info).1 i = E (.joint k n info) i.val ∧
      (qmacPair E k n info).2 j = E (.joint k n info) (32 + j.val)) ∧
    (∀ (p : Cipher) (M : Machine p) (s : M.State) (xs ys : List Frame),
      resume p M s (xs ++ ys) = resume p M (resume p M s xs) ys) ∧
    (∀ (p : Cipher) (M : Machine p) (s : M.State) (xs : List Frame) (x : Frame),
      resume p M s (xs ++ [x]) = (M.finish (resume p M s xs) x).2) ∧
    (∀ (p : Seed) (data : List UInt8) (E : Environment) (i : Fin (seedBytes p)),
      digest E p data i = E (.sha3 p data) i.val) := by
  refine ⟨fun _ _ _ _ _ _ => rfl, ?_, ?_, resume_append, ?_, fun _ _ _ _ => rfl⟩
  · intro p E k name i j
    have h : material p ≤ offset p := by cases p <;> decide
    exact ⟨lt_of_lt_of_le i.isLt (le_trans h (Nat.le_add_right _ _)), rfl, rfl⟩
  · intro E k n info i j
    exact ⟨lt_of_lt_of_le i.isLt (Nat.le_add_right _ _), rfl, rfl⟩
  · intro p M s xs x
    exact resume_append p M s xs [x]

end QRCS.Quantitative
