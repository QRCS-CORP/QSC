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

import CsxOutput

/-! QSA-LEAN-04. CSX-01, exact two-sided inversion before feed-forward. -/
set_option autoImplicit false
namespace QRCS.CSX
open Model

/-- Both profiles use the scalar permutation and its explicit reverse.
The separate feed-forward specification gives the bytes of the stream. -/
theorem coreInverse :
    (∀ (x : Word) (r : Nat), 0 < r ∧ r < 64 →
      shiftOr x r = x.rotateLeft r ∧ 0 < 64 - r ∧ 64 - r < 64) ∧
    (∀ (op : Op) (s : State), safeOp op = true →
      undoOp op (writeOp s op) = s ∧ writeOp (undoOp op s) op = s) ∧
    (∀ (ops : List Op) (s : State), ops.all safeOp = true →
      rewind ops (run ops s) = s ∧ run ops (rewind ops s) = s) ∧
    (∀ (a b c d : Fin 16) (u v w z : Nat) (ba : b ≠ a) (ad : a ≠ d) (dc : d ≠ c) (cb : c ≠ b)
      (s : State), u < 64 → v < 64 → w < 64 → z < 64 →
      let q := quarter a b c d u v w z ba ad dc cb
      run (quarterOps a b c d u v w z) s = q.forward s ∧
      q.backward (q.forward s) = s ∧ q.forward (q.backward s) = s) ∧
    (schedule = columns ++ diagonals ∧ columns.length = 32 ∧ diagonals.length = 32 ∧
      schedule.length = 64 ∧ schedule.all safeOp = true) ∧
    (∀ s : State, run schedule s = doubleRound.forward s ∧
      rewind schedule s = doubleRound.backward s) ∧
    (∀ s : State,
      (rewind columns (run columns s) = s ∧ run columns (rewind columns s) = s) ∧
      (rewind diagonals (run diagonals s) = s ∧ run diagonals (rewind diagonals s) = s) ∧
      (rewind schedule (run schedule s) = s ∧ run schedule (rewind schedule s) = s)) ∧
    (∀ (n extra : Nat) (s : State), loop (n + extra) (2*n) s = (0, (pairs n).forward s)) ∧
    (∀ (n : Nat) (s : State), unmix n s = (pairs n).backward s) ∧
    (∀ p : Profile, (p, rounds p, iterations p) ∈ [(.csx20,20,10), (.csx40,40,20)] ∧
      rounds p = 2 * iterations p ∧ 0 < iterations p) ∧
    (∀ (p : Profile) (s : State),
      loop (iterations p) (rounds p) s = (0, (pairs (iterations p)).forward s) ∧
      core p s = (pairs (iterations p)).forward s ∧
      inverseCore p s = (pairs (iterations p)).backward s) ∧
    (∀ (p : Profile) (s : State),
      inverseCore p (core p s) = s ∧ core p (inverseCore p s) = s) ∧
    (∀ s : State, inverseCore .csx20 (core .csx20 s) = s ∧
      core .csx20 (inverseCore .csx20 s) = s) ∧
    (∀ s : State, inverseCore .csx40 (core .csx40 s) = s ∧
      core .csx40 (inverseCore .csx40 s) = s) ∧
    (∀ (p : Profile) (s : State), outputWords p s = feedForward (iterations p) s) ∧
    (∀ (p : Profile) (s : State) (i : Fin 16),
      (outputWords p s i).toNat = ((core p s i).toNat + (s i).toNat) % 2^64) ∧
    (∀ (p : Profile) (s : State) (i : Fin 16), outputWords p s i = core p s i ↔ s i = 0) ∧
    (∀ p : Profile, ∃ s : State, outputWords p s ≠ core p s) ∧
    (∀ w : Word, decodeLE (leWord w) = w.toNat) ∧
    (∀ j : Fin 128, ∃ (i : Fin 16) (b : Fin 8), 8*i.val + b.val = j.val ∧
      ∀ (k : Fin 16) (c : Fin 8), 8*k.val + c.val = j.val → k = i ∧ c = b) ∧
    (∀ (p : Profile) (s : State), (outputBlock p s).length = 128 ∧
      ∀ (i : Fin 16) (b : Fin 8),
        (outputBlock p s)[8 * i.val + b.val]? =
          some (leByte (core p s i + s i) b) ∧
        ((outputBlock p s)[8 * i.val + b.val]?).map BitVec.toNat =
          some ((((core p s i).toNat + (s i).toNat) % 2^64 / 256 ^ b.val) % 256)) ∧
    ((0xffffffffffffffff : Word) + 1 = 0 ∧
      shiftOr (0x8000000000000000 : Word) 1 = 1 ∧
      shiftOr (1 : Word) 63 = 0x8000000000000000 ∧
      leWord 0x0706050403020100 = [0,1,2,3,4,5,6,7]) := by
  refine ⟨shift_rotation, op_inverse, run_inverse, ?_, schedule_exact,
    fun s => ⟨round_eq s, round_back s⟩, separate_rounds, loop_exact, unmix_exact,
    profile_count, core_exact, core_both, core_both .csx20, core_both .csx40,
    words_eq, word_value, word_same, output_witness, leWord_decode, offset_exact,
    byte_layout, boundary_cases⟩
  intro a b c d u v w z ba ad dc cb s hu hv hw hz
  let q := quarter a b c d u v w z ba ad dc cb
  exact ⟨quarter_eq a b c d u v w z ba ad dc cb hu hv hw hz s, q.undo s, q.redo s⟩

end QRCS.CSX
