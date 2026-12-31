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

import CtrBase
import KeyProfile

/-! RCS-03. Public state, byte-accounting and authenticated buffer guards. -/

set_option autoImplicit false
namespace QRCS.RCS.Counter
open QRCS.RCS.Model QRCS.RCS.Derivation

inductive Host where
  | w32 | w64

def sizeMax : Host → Nat
  | .w32 => 2^32 - 1
  | .w64 => 2^64 - 1

/-- Public metadata read by rcs_state_valid. An arbitrary kind also represents
a disposed or otherwise invalid cipher type. -/
structure Meta where
  kind : Nat
  roundsHeld : Nat
  elements : Nat
  deriving DecidableEq

/-- Build choices and the three public context fields. -/
structure Env where
  host : Host
  extended : Bool
  vector : Bool
  fields : Meta

/-- Dispatcher used by the tag and rate checks, including its else branch. -/
def selected (e : Env) : Profile :=
  if e.fields.kind = 1 then (if e.extended then .r256extended else .r256)
  else (if e.extended then .r512extended else .r512)

def perKey (vec : Bool) := 32 / (if vec then 16 else 4)

/-- The exact two alternatives in the initialized-state predicate. -/
abbrev stateOK (e : Env) : Prop :=
  (e.fields.kind = 1 ∧ e.fields.roundsHeld = (if e.extended then 22 else 14) ∧
    e.fields.elements = ((if e.extended then 22 else 14) + 1) * perKey e.vector) ∨
  (e.fields.kind = 2 ∧ e.fields.roundsHeld = (if e.extended then 30 else 21) ∧
    e.fields.elements = ((if e.extended then 30 else 21) + 1) * perKey e.vector)

def expected (p : Profile) (vec : Bool) : Meta :=
  ⟨if keyBytes p = 32 then 1 else 2, rounds p, (rounds p + 1) * perKey vec⟩

def initialized (h : Host) (p : Profile) (vec : Bool) : Env :=
  ⟨h, isExtended p, vec, expected p vec⟩

theorem state_iff (e : Env) :
    stateOK e ↔ e.fields = expected (selected e) e.vector := by
  obtain ⟨h, ext, v, ⟨kind, r, k⟩⟩ := e
  by_cases h1 : kind = 1
  · subst kind
    cases ext <;> simp [stateOK, selected, expected, rounds, keyBytes]
  · cases ext <;> simp [stateOK, selected, expected, rounds, keyBytes, h1]

theorem initialized_ok (h : Host) (p : Profile) (vec : Bool) :
    stateOK (initialized h p vec) ∧ selected (initialized h p vec) = p := by
  rw [state_iff]
  cases p <;> exact ⟨rfl, rfl⟩

/-- Logical payload bytes since initialization. The C count is total + 1. -/
structure Cursor where
  nonce : Nat
  total : Nat
  deriving DecidableEq

/-- The KMAC position is the actual entry position for this call. -/
structure Request where
  n : Nat
  checkpoint : Bool
  position : Nat
  deriving DecidableEq

def advance (c : Cursor) (a : Request) : Cursor :=
  ⟨c.nonce + charge a.n, c.total + a.n⟩

def space (p : Profile) (a : Request) : Nat :=
  a.n + if a.checkpoint then tagBytes p else 0

/-- Arithmetic from the authenticated C preflight. The size_t input
constraint is explicit because mathematical requests use naturals. -/
abbrev common (e : Env) (c : Cursor) (a : Request) : Prop :=
  stateOK e ∧ a.n ≤ sizeMax e.host ∧
  c.total + 1 ≤ 2^64 - 1 - 32 - 8 ∧
  a.n ≤ 2^64 - 1 - 32 - 8 - (c.total + 1) ∧
  (a.checkpoint = false ∨ a.n ≤ sizeMax e.host - tagBytes (selected e)) ∧
  a.position < rate (selected e)

theorem suffix_iff (t n : Nat) :
    (t + 1 ≤ 2^64 - 1 - 32 - 8 ∧ n ≤ 2^64 - 1 - 32 - 8 - (t + 1)) ↔
    t + n ≤ 2^64 - 42 := by omega

theorem tag_fits (p : Profile) (h : Host) : tagBytes p ≤ sizeMax h := by
  cases h <;> cases p <;> decide

theorem host_limit (h : Host) : sizeMax h < 2^64 := by cases h <;> decide

theorem space_iff (p : Profile) (h : Host) (a : Request) :
    (a.n ≤ sizeMax h ∧ (a.checkpoint = false ∨ a.n ≤ sizeMax h - tagBytes p)) ↔
    space p a ≤ sizeMax h := by
  have bound := tag_fits p h
  unfold space
  cases a.checkpoint <;> simp <;> omega

theorem common_iff (e : Env) (c : Cursor) (a : Request) :
    common e c a ↔
    e.fields = expected (selected e) e.vector ∧
    a.position < rate (selected e) ∧ c.total + a.n ≤ 2^64 - 42 ∧
    space (selected e) a ≤ sizeMax e.host := by
  rw [← state_iff, ← suffix_iff, ← space_iff]
  constructor
  · rintro ⟨hs, hn, ht, hc, hf, hp⟩
    exact ⟨hs, hp, ⟨ht, hc⟩, hn, hf⟩
  · rintro ⟨hs, hp, ⟨ht, hc⟩, hn, hf⟩
    exact ⟨hs, hn, ht, hc, hf, hp⟩

end QRCS.RCS.Counter
