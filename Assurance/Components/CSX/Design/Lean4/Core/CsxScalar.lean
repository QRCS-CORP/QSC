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

import CsxMix

/-! CSX-01. A straight-line interpreter for the scalar assignments. -/
set_option autoImplicit false
namespace QRCS.CSX.Model

/-- One scalar statement, with destination first. -/
inductive Op where
  | add (dst src : Fin 16)
  | turn (dst src : Fin 16) (r : Nat)
  deriving DecidableEq

/-- Both shifts in the scalar expression are strictly below the word width. -/
def safeOp : Op → Bool
  | .add d a => decide (a ≠ d)
  | .turn d a r => decide (a ≠ d ∧ 0 < r ∧ r < 64)

def shiftOr (x : Word) (r : Nat) : Word := (x <<< r) ||| (x >>> (64 - r))

theorem shift_rotation (x : Word) (r : Nat) (hr : 0 < r ∧ r < 64) :
    shiftOr x r = x.rotateLeft r ∧ 0 < 64 - r ∧ 64 - r < 64 := by
  rw [BitVec.rotateLeft_def, Nat.mod_eq_of_lt hr.2]
  exact ⟨rfl, by omega, by omega⟩

def writeOp (s : State) : Op → State
  | .add d a => change d a (fun x y => x + y) s
  | .turn d a r => change d a (fun x y => shiftOr (x ^^^ y) r) s

def undoOp : Op → State → State
  | .add d a => change d a (fun x y => x - y)
  | .turn d a r => change d a (unrot r)

theorem turn_eq (s : State) (d a : Fin 16) (r : Nat) (hr : 0 < r ∧ r < 64) :
    writeOp s (.turn d a r) = change d a (rot r) s := by
  funext i
  simp only [writeOp, change, rot, (shift_rotation _ r hr).1]

theorem op_inverse (op : Op) (s : State) (ok : safeOp op = true) :
    undoOp op (writeOp s op) = s ∧ writeOp (undoOp op s) op = s := by
  cases op with
  | add d a =>
    have h : a ≠ d := of_decide_eq_true ok
    exact ⟨(addLane d a h).undo s, (addLane d a h).redo s⟩
  | turn d a r =>
    have h : a ≠ d ∧ 0 < r ∧ r < 64 := of_decide_eq_true ok
    rw [turn_eq _ _ _ _ h.2, turn_eq _ _ _ _ h.2]
    exact ⟨(rotateLane d a h.1 r).undo s, (rotateLane d a h.1 r).redo s⟩

def run (ops : List Op) (s : State) := ops.foldl writeOp s
def rewind (ops : List Op) (s : State) := ops.foldr undoOp s

theorem run_append (xs ys : List Op) (s : State) :
    run (xs ++ ys) s = run ys (run xs s) := List.foldl_append

theorem run_inverse (ops : List Op) (s : State) (ok : ops.all safeOp = true) :
    rewind ops (run ops s) = s ∧ run ops (rewind ops s) = s := by
  induction ops generalizing s with
  | nil => exact ⟨rfl,rfl⟩
  | cons x xs ih =>
    simp only [List.all_cons, Bool.and_eq_true] at ok
    change undoOp x (rewind xs (run xs (writeOp s x))) = s ∧
      run xs (writeOp (undoOp x (rewind xs s)) x) = s
    rw [(ih (writeOp s x) ok.2).1, (op_inverse x s ok.1).1,
      (op_inverse x (rewind xs s) ok.1).2, (ih s ok.2).2]
    exact ⟨rfl,rfl⟩

end QRCS.CSX.Model
