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

/-! CSX-01. Core definitions and supporting identities from the frozen CSX
analysis. Only the scalar mixing and feed-forward portion is needed here. -/
set_option autoImplicit false
namespace QRCS.CSX.Model

abbrev Word := BitVec 64
abbrev State := Fin 16 → Word

/-- Cancel a left rotation at every bit position, including the wrapped suffix. -/
theorem undoLeft (x : Word) (r : Nat) : (x.rotateLeft r).rotateRight r = x := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hr : r % 64 < 64 := Nat.mod_lt _ (by decide)
  rw [BitVec.getLsbD_rotateRight]
  by_cases h : i < 64 - r % 64
  · rw [ite_eq_left h, BitVec.getLsbD_rotateLeft,
        ite_eq_right (show ¬ (r % 64 + i < r % 64) by omega),
        decide_eq_true (show r % 64 + i < 64 by omega), Bool.true_and,
        show r % 64 + i - r % 64 = i by omega]
  · rw [ite_eq_right h, decide_eq_true hi, Bool.true_and, BitVec.getLsbD_rotateLeft,
        ite_eq_left (show i - (64 - r % 64) < r % 64 by omega),
        show 64 - r % 64 + (i - (64 - r % 64)) = i by omega]

/-- Cancel the inverse rotation in the opposite order. -/
theorem undoRight (x : Word) (r : Nat) : (x.rotateRight r).rotateLeft r = x := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hr : r % 64 < 64 := Nat.mod_lt _ (by decide)
  rw [BitVec.getLsbD_rotateLeft]
  by_cases h : i < r % 64
  · rw [ite_eq_left h, BitVec.getLsbD_rotateRight,
        ite_eq_right (show ¬ (64 - r % 64 + i < 64 - r % 64) by omega),
        decide_eq_true (show 64 - r % 64 + i < 64 by omega), Bool.true_and,
        show 64 - r % 64 + i - (64 - r % 64) = i by omega]
  · rw [ite_eq_right h, decide_eq_true hi, Bool.true_and, BitVec.getLsbD_rotateRight,
        ite_eq_left (show i - r % 64 < 64 - r % 64 by omega),
        show r % 64 + (i - r % 64) = i by omega]

/-- Both orders of a reversible state operation. -/
structure Mix where
  forward : State → State
  backward : State → State
  undo : ∀ s, backward (forward s) = s
  redo : ∀ s, forward (backward s) = s

/-- Apply the left operation first and undo in reverse order. -/
def Mix.followedBy (p q : Mix) : Mix where
  forward := fun s => q.forward (p.forward s)
  backward := fun s => p.backward (q.backward s)
  undo := fun s => by simp only [q.undo, p.undo]
  redo := fun s => by simp only [p.redo, q.redo]

def change (d a : Fin 16) (f : Word → Word → Word) (s : State) : State :=
  fun i => if i = d then f (s d) (s a) else s i

/-- A separate source lane survives the destination write. -/
theorem changeCancel (d a : Fin 16) (h : a ≠ d) (f g : Word → Word → Word)
    (cancel : ∀ x y, g (f x y) y = x) (s : State) :
    change d a g (change d a f s) = s := by
  funext i
  by_cases e : i = d
  · subst i
    simp [change, h, cancel]
  · simp only [change, ite_eq_right e]

def addLane (d a : Fin 16) (h : a ≠ d) : Mix where
  forward := change d a (fun x y => x + y)
  backward := change d a (fun x y => x - y)
  undo := changeCancel d a h (fun x y => x + y) (fun x y => x - y) BitVec.add_sub_cancel
  redo := changeCancel d a h (fun x y => x - y) (fun x y => x + y) BitVec.sub_add_cancel

def rot (r : Nat) (x y : Word) := (x ^^^ y).rotateLeft r
def unrot (r : Nat) (x y : Word) := x.rotateRight r ^^^ y

def rotateLane (d a : Fin 16) (h : a ≠ d) (r : Nat) : Mix where
  forward := change d a (rot r)
  backward := change d a (unrot r)
  undo := changeCancel d a h (rot r) (unrot r) (by
    intro x y
    rw [unrot, rot, undoLeft, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero])
  redo := changeCancel d a h (unrot r) (rot r) (by
    intro x y
    rw [rot, unrot, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero, undoRight])

/-- The four additions and four rotated XORs of a scalar quarter round. -/
def quarter (a b c d : Fin 16) (r₁ r₂ r₃ r₄ : Nat)
    (ba : b ≠ a) (ad : a ≠ d) (dc : d ≠ c) (cb : c ≠ b) : Mix :=
  (addLane a b ba).followedBy (rotateLane d a ad r₁)
    |>.followedBy (addLane c d dc) |>.followedBy (rotateLane b c cb r₂)
    |>.followedBy (addLane a b ba) |>.followedBy (rotateLane d a ad r₃)
    |>.followedBy (addLane c d dc) |>.followedBy (rotateLane b c cb r₄)

/-- Exact lane and rotation schedule in csx_permute_p1024c. -/
def doubleRound : Mix :=
  quarter 0 4 8 12 38 19 10 55 (by decide) (by decide) (by decide) (by decide)
    |>.followedBy (quarter 1 5 9 13 33 4 51 13 (by decide) (by decide) (by decide) (by decide))
    |>.followedBy (quarter 2 6 10 14 16 34 56 51 (by decide) (by decide) (by decide) (by decide))
    |>.followedBy (quarter 3 7 11 15 4 53 42 41 (by decide) (by decide) (by decide) (by decide))
    |>.followedBy (quarter 0 5 10 15 34 41 59 17 (by decide) (by decide) (by decide) (by decide))
    |>.followedBy (quarter 1 6 11 12 23 31 37 20 (by decide) (by decide) (by decide) (by decide))
    |>.followedBy (quarter 2 7 8 13 31 44 47 46 (by decide) (by decide) (by decide) (by decide))
    |>.followedBy (quarter 3 4 9 14 12 47 44 30 (by decide) (by decide) (by decide) (by decide))

def pairs : Nat → Mix
  | 0 => ⟨id, id, fun _ => rfl, fun _ => rfl⟩
  | n + 1 => (pairs n).followedBy doubleRound

/-- The supported profiles use n = 10 and n = 20 respectively. -/
theorem reversiblePairs (n : Nat) (s : State) :
    (pairs n).backward ((pairs n).forward s) = s ∧
    (pairs n).forward ((pairs n).backward s) = s :=
  ⟨(pairs n).undo s, (pairs n).redo s⟩

/-- Output words before LE64 encoding. The preceding inverse applies only to the core. -/
def feedForward (n : Nat) (s : State) : State :=
  fun i => (pairs n).forward s i + s i

abbrev Octet := BitVec 8

end QRCS.CSX.Model
