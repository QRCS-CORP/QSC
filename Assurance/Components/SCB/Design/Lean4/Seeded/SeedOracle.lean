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

import SeedAddress

/-!
SCB-05. Lazy ideal functions. A fresh call consumes a row of independent
random bytes. A repeat reads the stored row and discards the proposed row.
-/

set_option autoImplicit false
namespace QRCS.SCB.Ideal

/-- Partial table for all three domains at a fixed public profile. -/
abbrev Table := Address → Option Bytes

def emptyTable : Table := fun _ => none

/-- Return the entire row even when the caller reads only a prefix. -/
def answer (T : Table) (a : Address) (row : Bytes) : Bytes := (T a).getD row

/-- Installing an answer can never change a previously assigned row. -/
def install (T : Table) (a : Address) (row : Bytes) : Table :=
  fun b => if b = a then some (answer T a row) else T b

theorem repeated (T : Table) (a : Address) (x y : Bytes) :
    answer (install T a x) a y = answer T a x := by
  simp only [answer, install, ↓reduceIte, Option.getD_some]

theorem retained (T : Table) (a b : Address) (x value : Bytes) (h : T b = some value) :
    install T a x b = some value := by
  by_cases eq : b = a
  · subst b
    simp only [install, answer, h, ↓reduceIte, Option.getD_some]
  · rw [install, ite_eq_right eq, h]

/-- A later long read extends the very same bytes, even after a short read. -/
theorem same_stream (T : Table) (a : Address) (x y : Bytes) (u v : Nat) (h : u ≤ v) :
    ((answer (install T a x) a y).take v).take u = (answer T a x).take u := by
  rw [repeated, List.take_take, Nat.min_eq_left h]

/-- No assigned location projects to a word in the protected list. -/
def Clear (d : Config) (T : Table) (xs : List Bytes) : Prop :=
  ∀ a : Address, candidate d a ∈ xs → T a = none

theorem fresh_row (d : Config) (T : Table) (xs : List Bytes) (a : Address) (r : Bytes)
    (clear : Clear d T xs) (hit : candidate d a ∈ xs) :
    answer T a r = r := by
  rw [answer, clear a hit]
  rfl

/-- Adding a different projected word leaves a protected set untouched. -/
theorem clear_install (d : Config) (T : Table) (xs : List Bytes) (a : Address) (r : Bytes)
    (clear : Clear d T xs) (safe : candidate d a ∉ xs) :
    Clear d (install T a r) xs := by
  intro b hb
  have ne : b ≠ a := fun eq => safe (eq ▸ hb)
  rw [install, ite_eq_right ne, clear b hb]

/-- Each request is charged for its entire encoded input and requested return. -/
structure Query where
  addr : Address
  want : Nat

def cost (x : Query) := x.addr.input.length + x.want

/-- SHA3 provides at most a digest. SHAKE and named cSHAKE can be extended. -/
def legal (d : Config) (b : Nat) (x : Query) : Bool :=
  decide (cost x ≤ b ∧ (x.addr.domain = .digest → x.want ≤ width d.p))

/-- Adaptive classical decision tree, after fixing the public challenge and coins. -/
inductive Plan where
  | stop (verdict : Bool)
  | ask (query : Query) (cont : Bytes → Plan)

structure View where
  verdict : Bool
  trace : List Query

/-- One row per available query. An unaffordable call receives no response
and rejects. Invalid budgets do not give the observer a new oracle. -/
def play (d : Config) (T : Table) (b : Nat) (rows : List Bytes) (a : Plan) : View :=
  match a, rows with
  | .stop v, _ => ⟨v, []⟩
  | .ask _ _, [] => ⟨false, []⟩
  | .ask x k, r :: rs =>
    if legal d b x then
      let reply := (answer T x.addr r).take x.want
      let v := play d (install T x.addr r) (b - cost x) rs (k reply)
      ⟨v.verdict, x :: v.trace⟩
    else ⟨false, []⟩
termination_by rows.length

/-- Repeated queries are charged as well. -/
theorem play_limits (d : Config) (T : Table) (b : Nat) (rows : List Bytes) (a : Plan) :
    let tr := (play d T b rows a).trace
    tr.length ≤ rows.length ∧ (tr.map cost).sum ≤ b := by
  induction rows generalizing T b a with
  | nil => cases a <;> simp [play]
  | cons r rs ih =>
    cases a with
    | stop v => simp [play]
    | ask x k =>
      by_cases h : legal d b x = true
      · have hc := (of_decide_eq_true (show decide (cost x ≤ b ∧
            (x.addr.domain = .digest → x.want ≤ width d.p)) = true from h)).1
        have recBound := ih (install T x.addr r) (b - cost x)
          (k ((answer T x.addr r).take x.want))
        simp only [play, h, ↓reduceIte, List.length_cons, List.map_cons, List.sum_cons]
        exact ⟨Nat.succ_le_succ recBound.1, Nat.le_trans (Nat.add_le_add_left recBound.2 _)
          (Nat.le_of_eq (Nat.add_sub_of_le hc))⟩
      · simp [play, h]

end QRCS.SCB.Ideal
