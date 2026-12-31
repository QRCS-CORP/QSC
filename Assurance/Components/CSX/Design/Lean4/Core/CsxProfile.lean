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

import CsxSchedule

/-! CSX-01. Loop invariant, termination at zero and inverse for either round count. -/
set_option autoImplicit false
namespace QRCS.CSX.Model

inductive Profile where
  | csx20
  | csx40
  deriving DecidableEq

def rounds : Profile → Nat
  | .csx20 => 20
  | .csx40 => 40

def iterations (p : Profile) := rounds p / 2

theorem profile_count (p : Profile) :
    (p, rounds p, iterations p) ∈ [(.csx20,20,10), (.csx40,40,20)] ∧
    rounds p = 2 * iterations p ∧ 0 < iterations p := by
  cases p <;> decide

/-- Remaining loop iterations are bounded by fuel. The source guard tests
the remaining round count. Each pass executes two rounds, then subtracts two. -/
def loop : Nat → Nat → State → Nat × State
  | 0, ctr, s => (ctr, s)
  | n + 1, ctr, s =>
    if ctr = 0 then (ctr, s) else loop n (ctr - 2) (run schedule s)

/-- Reverse the completed loop by unwinding the scalar assignments. -/
def unmix : Nat → State → State
  | 0, s => s
  | n + 1, s => unmix n (rewind schedule s)

/-- Moving one iteration to the front leaves the same list of identical pairs. -/
private theorem pair_step (n : Nat) (s : State) :
    (pairs n).forward (doubleRound.forward s) = (pairs (n+1)).forward s := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [pairs, Mix.followedBy] at ih ⊢
    exact congrArg doubleRound.forward ih

/-- Every reached counter is even. With enough fuel, neither a residual
round nor an additional iteration is possible. -/
theorem loop_exact (n extra : Nat) (s : State) :
    loop (n + extra) (2*n) s = (0, (pairs n).forward s) := by
  induction n generalizing s with
  | zero =>
    cases extra <;> rfl
  | succ n ih =>
    rw [Nat.succ_add, loop, ite_eq_right (by omega), show 2 * (n+1) - 2 = 2*n by omega,
      round_eq, ih, pair_step]

theorem unmix_exact (n : Nat) (s : State) : unmix n s = (pairs n).backward s := by
  induction n generalizing s with
  | zero => rfl
  | succ n ih =>
    rw [unmix, ih, round_back]
    rfl

def core (p : Profile) (s : State) := (loop (iterations p) (rounds p) s).2
def inverseCore (p : Profile) (s : State) := unmix (iterations p) s

theorem core_exact (p : Profile) (s : State) :
    loop (iterations p) (rounds p) s = (0, (pairs (iterations p)).forward s) ∧
    core p s = (pairs (iterations p)).forward s ∧
    inverseCore p s = (pairs (iterations p)).backward s := by
  have h := loop_exact (iterations p) 0 s
  rw [Nat.add_zero, ← (profile_count p).2.1] at h
  exact ⟨h,congrArg Prod.snd h,unmix_exact _ _⟩

theorem core_both (p : Profile) (s : State) :
    inverseCore p (core p s) = s ∧ core p (inverseCore p s) = s := by
  rw [(core_exact p _).2.2, (core_exact p _).2.1, (core_exact p _).2.1, (core_exact p _).2.2]
  exact reversiblePairs _ _

end QRCS.CSX.Model
