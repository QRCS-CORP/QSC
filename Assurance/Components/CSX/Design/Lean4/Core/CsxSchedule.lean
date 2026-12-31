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

import CsxScalar

/-! CSX-01. Agreement between scalar assignments and ordered quarter rounds. -/
set_option autoImplicit false
namespace QRCS.CSX.Model

/-- Assignments in the loop body of csx_permute_p1024c in source order.
The runner checks this literal list against the scalar assignments and the
separate reference tuple tables before invoking Lean. -/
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

def quarterOps (a b c d : Fin 16) (u v w z : Nat) : List Op :=
  [.add a b, .turn d a u, .add c d, .turn b c v,
   .add a b, .turn d a w, .add c d, .turn b c z]

def columns : List Op :=
  quarterOps 0 4 8 12 38 19 10 55 ++ quarterOps 1 5 9 13 33 4 51 13 ++
  quarterOps 2 6 10 14 16 34 56 51 ++ quarterOps 3 7 11 15 4 53 42 41

def diagonals : List Op :=
  quarterOps 0 5 10 15 34 41 59 17 ++ quarterOps 1 6 11 12 23 31 37 20 ++
  quarterOps 2 7 8 13 31 44 47 46 ++ quarterOps 3 4 9 14 12 47 44 30

theorem schedule_exact :
    schedule = columns ++ diagonals ∧ columns.length = 32 ∧ diagonals.length = 32 ∧
    schedule.length = 64 ∧ schedule.all safeOp = true := by decide

/-- Each group of eight word writes is the specified quarter round. -/
theorem quarter_eq (a b c d : Fin 16) (u v w z : Nat)
    (ba : b ≠ a) (ad : a ≠ d) (dc : d ≠ c) (cb : c ≠ b)
    (hu : u < 64) (hv : v < 64) (hw : w < 64) (hz : z < 64) (s : State) :
    run (quarterOps a b c d u v w z) s = (quarter a b c d u v w z ba ad dc cb).forward s := by
  have rotFn (r : Nat) (hr : r < 64) : rot r = fun x y => shiftOr (x ^^^ y) r := by
    funext x y
    rw [rot, BitVec.rotateLeft_def, Nat.mod_eq_of_lt hr]
    rfl
  simp only [run, quarterOps, List.foldl_cons, List.foldl_nil, writeOp, quarter, Mix.followedBy,
    addLane, rotateLane, rotFn u hu, rotFn v hv, rotFn w hw, rotFn z hz]

theorem round_eq (s : State) : run schedule s = doubleRound.forward s := by
  rw [schedule_exact.1, columns, diagonals]
  simp only [run_append]
  simp only [doubleRound, Mix.followedBy]
  repeat' rw [quarter_eq _ _ _ _ _ _ _ _ (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)]

theorem round_back (s : State) : rewind schedule s = doubleRound.backward s := by
  have e := (run_inverse schedule (doubleRound.backward s) schedule_exact.2.2.2.2).1
  rw [round_eq, doubleRound.redo] at e
  exact e

theorem separate_rounds (s : State) :
    (rewind columns (run columns s) = s ∧ run columns (rewind columns s) = s) ∧
    (rewind diagonals (run diagonals s) = s ∧ run diagonals (rewind diagonals s) = s) ∧
    (rewind schedule (run schedule s) = s ∧ run schedule (rewind schedule s) = s) :=
  ⟨run_inverse _ _ (by decide), run_inverse _ _ (by decide), run_inverse _ _ schedule_exact.2.2.2.2⟩

end QRCS.CSX.Model
