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

import AuthGame

/-!
QMAC-05. Compile an authentication strategy to a Boolean test of a joint
derivation oracle. The test sees each pair only through an oracle response.
-/

set_option autoImplicit false
open scoped Classical
namespace QRCS.QMAC.Auth
noncomputable section

/-- A classical adaptive oracle test. At each query the local charge
counts the framed blocks processed by the authentication simulation. -/
inductive Test (I : Type) where
  | result (bit : Bool)
  | query (i : I) (blocks : ℕ) (next : Pair → Test I)

variable {I : Type} {d q v : ℕ}

/-- Evaluate against one function. Repeated inputs return the same pair. -/
def run (T : Table I) : Test I → Bool
  | .result b => b
  | .query i _ next => run T (next (T i))

/-- Bound both derivation calls and charged block steps along every path. -/
inductive Limited : ℕ → ℕ → Test I → Prop where
  | result {r b : ℕ} {bit : Bool} : Limited r b (.result bit)
  | query {r b n limit : ℕ} {i : I} {next : Pair → Test I}
      (cost : n + b ≤ limit) (branches : ∀ k, Limited r b (next k)) :
      Limited (r + 1) limit (.query i n next)

/-- Simulate the authentication interface. The only secret operation
available to the simulator is querying the joint pair at a public input. -/
def simulate (u : Inputs I) : History I → Plan I d → Test I
  | _, .stop => .result false
  | s, .issue i m _ next =>
    if unused u s i then
      .query i (frame m).length (fun k =>
        let t := tag k m
        simulate u (record s i m t) (next t))
    else .result false
  | s, .check i m t _ next =>
    .query i (frame m).length (fun k =>
      if s i = some (m, t) then simulate u s (next true)
      else if tag k m = t then .result true
      else simulate u s (next false))

/-- Pointwise equality of the two experiments for every fixed oracle. -/
theorem simulate_eq (u : Inputs I) (T : Table I) (s : History I) (a : Plan I d) :
    run T (simulate u s a) = true ↔ wins u T s a := by
  induction a generalizing s with
  | stop => simp [simulate, run, wins]
  | issue i m _ next ih =>
    by_cases e : unused u s i
    · simp only [simulate, wins, ite_eq_left e, run, ih]
    · simp [simulate, wins, e, run]
  | check i m t _ next ih =>
    by_cases e : s i = some (m,t)
    · simp only [simulate, wins, run, ite_eq_left e, ih]
    · by_cases ht : tag (T i) m = t
      · simp [simulate, wins, e, run, ht]
      · simp [simulate, wins, e, run, ht, ih]

/-- The overhead counts at most one joint query per interaction and
exactly the framed size as its worst-case local block charge. -/
theorem simulate_limited (u : Inputs I) (s : History I) (a : Plan I d)
    (cap : Budget q v a) : Limited (q + v) ((q + v) * d) (simulate u s a) := by
  induction cap generalizing s with
  | stop =>
    rw [simulate]
    exact .result
  | @issue q v i m ok next _ ih =>
    rw [simulate, Nat.succ_add, Nat.succ_mul]
    split
    · apply Limited.query (b := (q + v) * d)
      · rw [frame_length, add_comm]
        exact Nat.add_le_add_left ok.2 _
      · intro k
        exact ih _ _
    · exact .result
  | @check q v i m t ok next _ ih =>
    rw [simulate, Nat.add_succ, Nat.succ_mul]
    apply Limited.query (b := (q + v) * d)
    · rw [frame_length, add_comm]
      exact Nat.add_le_add_left ok.2 _
    · intro k
      split
      · exact ih true s
      · split
        · exact .result
        · exact ih false s

/-- The reduction begins with no disclosed tags and uses the same tape
as the authentication strategy. -/
def reduction {C : Type} (u : Inputs I) (a : C → Plan I d) (c : C) : Test I :=
  simulate u (fun _ => none) (a c)

end
end QRCS.QMAC.Auth
