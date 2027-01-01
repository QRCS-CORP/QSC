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

import KeccakRound

/-!
QSA-LEAN-10. A materialized Keccak-f[1600] and its specification.
The adapter exposes only the fixed 24-round function to the sponge.
-/

set_option autoImplicit false
namespace QRCS.Keccak
open QRCS.SCB

/-- Force each row into a data value before any lookups. -/
private structure Row (α : Type) where
  a : α
  b : α
  c : α
  d : α
  e : α

@[noinline] private def tabulate {α : Type} (f : Fin 5 → α) : Row α :=
  ⟨f 0, f 1, f 2, f 3, f 4⟩

private def lookup {α : Type} (r : Row α) (i : Fin 5) : α :=
  match i.val with
  | 0 => r.a
  | 1 => r.b
  | 2 => r.c
  | 3 => r.d
  | _ => r.e

private theorem lookup_eq {α : Type} (f : Fin 5 → α) (i : Fin 5) :
    lookup (tabulate f) i = f i := by
  have cases5 : ∀ j : Fin 5, j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 := by decide
  rcases cases5 i with rfl | rfl | rfl | rfl | rfl <;> rfl

/-- Store the 25 lane values once per step. -/
@[noinline] private def materialize (a : State) : Row (Row Lane) :=
  tabulate fun x => tabulate (a x)

private def readRows (v : Row (Row Lane)) (x y : Fin 5) : Lane :=
  lookup (lookup v x) y

private theorem read_eq (a : State) : readRows (materialize a) = a := by
  funext x y
  simp only [readRows, materialize, lookup_eq]

/-- Executable counterpart of the five mathematical steps. -/
def roundExec (i : Nat) (a : State) : State := iota i (chi (rhoPi (theta a)))

theorem round_eq (i : Nat) (a : State) : roundExec i a = roundSpec i a := by
  rfl

/-- The next round number is the number of rounds already executed. -/
def iterateRounds (step : Nat → State → State) (a : State) : Nat → State
  | 0 => a
  | n + 1 => step n (iterateRounds step a n)

private theorem iter_eq (a : State) (n : Nat) :
    iterateRounds roundExec a n = iterateRounds roundSpec a n := by
  induction n with
  | zero => rfl
  | succ n ih => rw [iterateRounds, iterateRounds, round_eq, ih]

/-- Each recursive step returns 25 concrete lanes. This prevents a fresh
traversal of earlier rounds when the next round reads a lane repeatedly. -/
private def packed (a : State) : Nat → Row (Row Lane)
  | 0 => materialize a
  | n + 1 => materialize (roundExec n (readRows (packed a n)))

private theorem packed_eq (a : State) (n : Nat) :
    readRows (packed a n) = iterateRounds roundExec a n := by
  induction n with
  | zero => rw [packed, read_eq, iterateRounds]
  | succ n ih => rw [packed, read_eq, ih, iterateRounds]

/-- Keep the result type abstract so the compiled function evaluates the
entire transformation before returning its byte reader to the sponge. -/
@[noinline, nospecialize] private def project {α : Type} (out : Row (Row Lane) → α)
    (_rounds : Nat) (s : Lanes) : α :=
  out (packed (load s) 24)

private def asBytes (v : Row (Row Lane)) : Lanes := store (readRows v)

/-- Keccak-f[1600] as a 200-byte transformation. -/
def keccakF (s : Lanes) : Lanes := project asBytes 24 s

/-- The SCB signature takes a round count. Only 24 is used by the sponge.
The adapter selects the same fixed function for every argument. -/
def fixed : QRCS.SCB.Keccak := project asBytes

/-- Pass the materialized permutation as a first-class operation to an observer. -/
@[noinline, nospecialize] def withPermutation {α : Type} (observe : QRCS.SCB.Keccak → α) : α :=
  observe (project asBytes)

theorem observe_eq {α : Type} (observe : QRCS.SCB.Keccak → α) :
    withPermutation observe = observe fixed := rfl

/-- A second interface for the BitVec byte states of the record constructions. -/
def bitState (s : Fin 200 → BitVec 8) : Fin 200 → BitVec 8 :=
  fun i => BitVec.ofFin (keccakF (fun j => (s j).toFin) i)

private theorem on_bytes (s : Lanes) :
    load (keccakF s) = iterateRounds roundSpec (load s) 24 := by
  rw [keccakF, project, asBytes, load_store, packed_eq, iter_eq]

/-- Every scheduled prefix realizes the reference steps. Both byte interfaces
use 24 rounds, with no transposition or extra permutation at the boundary. -/
theorem permutation :
    (∀ (i : Fin 24) (a : State), roundExec i.val a =
      iota i.val (chi (piStep (rho (theta a))))) ∧
    (∀ (a : State) (n : Nat), n ≤ 24 →
      iterateRounds roundExec a n = iterateRounds roundSpec a n) ∧
    (∀ s : Lanes, load (fixed 24 s) = iterateRounds roundSpec (load s) 24) ∧
    (∀ (s : Fin 200 → BitVec 8) (i : Fin 200), (bitState s i).toFin =
      store (iterateRounds roundSpec (load (fun j => (s j).toFin)) 24) i) := by
  refine ⟨fun i => round_eq i.val, fun a n _ => iter_eq a n, on_bytes, ?_⟩
  intro s i
  rw [← on_bytes, store_load]
  rfl

end QRCS.Keccak
