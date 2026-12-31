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

import FreshInputs

/-! RCS-05. Finite classical query trees, replay exclusion, and resource accounting. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Fresh
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter
noncomputable section

/-- Each local step has a public work charge. Left and right records share
their header. A verification continuation sees either rejection or the
entire authenticated plaintext. A random tape selects a deterministic tree. -/
inductive Plan (p : Profile) where
  | done (work : ℕ) (guess : Bool)
  | issue (work : ℕ) (h : Header) (l r : Bytes) (next : Bytes → Tag p → Plan p)
  | check (work : ℕ) (h : Header) (ct : Bytes) (t : Tag p) (next : Option Bytes → Plan p)

structure Fuel where
  issues : ℕ
  checks : ℕ
  blocks : ℕ
  bytes : ℕ
  time : ℕ

def spend (w : Fuel) (work n len : ℕ) : Fuel :=
  ⟨w.issues - 1, w.checks, w.blocks - charge n, w.bytes - len, w.time - (work + 1)⟩

def debit (w : Fuel) (work len : ℕ) : Fuel :=
  ⟨w.issues, w.checks - 1, w.blocks, w.bytes - len, w.time - (work + 1)⟩

/-- A prior encryption reserves its starting nonce and its half-open block
interval. Empty requests still reserve their nonce as a record identity. -/
abbrev Ledger := List (ℕ × ℕ)

def unused (s : Ledger) (v n : ℕ) : Prop :=
  ∀ u ∈ s, v ≠ u.1 ∧ ∀ i < n, ∀ j < u.2, v + i ≠ u.1 + j

def Safe (p : Profile) (d : Domain) (w : Fuel) (s : Ledger) : Plan p → Prop
  | .done t _ => t + 1 ≤ w.time
  | .issue t h l r next =>
    Legal p d h l.length ∧ l.length = r.length ∧ unused s h.nonce (charge l.length) ∧
    0 < w.issues ∧ charge l.length ≤ w.blocks ∧ volume h l.length ≤ w.bytes ∧ t + 1 ≤ w.time ∧
    ∀ x : Bytes, x.length = l.length → ∀ tag,
      Safe p d (spend w t l.length (volume h l.length))
        ((h.nonce, charge l.length) :: s) (next x tag)
  | .check t h ct _ next =>
    Legal p d h ct.length ∧ 0 < w.checks ∧ volume h ct.length ≤ w.bytes ∧ t + 1 ≤ w.time ∧
    ∀ reply, Safe p d (debit w t (volume h ct.length)) s (next reply)

def DomainOK (p : Profile) (d : Domain) (w : Fuel) : Prop :=
  d.info.length ≤ sizeMax d.host / 8 ∧ w.blocks ≤ 2^256 ∧
  (∀ n ∈ d.aadWidths, n < 2^32) ∧ 0 < tagBytes p

abbrev Oracle (L : ℕ) (p : Profile) := Addr L → Tag p

def choose (b : Bool) (l r : Bytes) := if b then r else l

theorem choice_size (b : Bool) (l r : Bytes) (eq : l.length = r.length) :
    (choose b l r).length = l.length := by cases b <;> simp [choose, eq]

/-- Real left-or-right experiment with decryption when live is true.
Reject every issued transcript. Its only valid full tag would be an
exact replay. An unissued transcript may be checked repeatedly. -/
def play {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Oracle L p) (b live : Bool)
    (seen : List (Addr L)) : Plan p → Bool
  | .done _ g => g
  | .issue _ h l r next =>
    let ct := crypt P h.nonce (choose b l r)
    let i := location L h ct
    play P F b live (i :: seen) (next ct (F i))
  | .check _ h ct t next =>
    let i := location L h ct
    if live = true ∧ i ∉ seen ∧ F i = t then
      play P F b live seen (next (some (crypt P h.nonce ct)))
    else play P F b live seen (next none)

/-- A genuine response is fixed for each issued transcript. -/
theorem fresh_pair {L : ℕ} {p : Profile} (F : Oracle L p) (s : List (Addr L))
    (i : Addr L) (t : Tag p) :
    (i ∉ s ∧ F i = t) ↔ ((i,t) ∉ s.map (fun j => (j,F j)) ∧ F i = t) := by
  by_cases eq : F i = t
  · subst t
    constructor
    · rintro ⟨no, he⟩
      refine ⟨fun h => no ?_, he⟩
      obtain ⟨x, mem, hx⟩ := List.mem_map.mp h
      have eq' : x = i := congrArg Prod.fst hx
      rw [← eq']
      exact mem
    · rintro ⟨no, he⟩
      exact ⟨fun hi => no (List.mem_map.mpr ⟨i, hi, rfl⟩), he⟩
  · simp [eq]

/-- Bounded addressing identifies exactly the public header and ciphertext.
This includes a record whose payload uses no counters. -/
theorem identity_iff (L : ℕ) (p : Profile) (d : Domain) (h g : Header) (x y : Bytes)
    (hx : Legal p d h x.length) (hy : Legal p d g y.length)
    (lx : volume h x.length ≤ L) (ly : volume g y.length ≤ L) :
    location L h x = location L g y ↔ h = g ∧ x = y := by
  constructor
  · intro e
    have f := congrArg raw e
    unfold location at f
    rw [address_exact _ _ (by rwa [encoded_length]),
        address_exact _ _ (by rwa [encoded_length])] at f
    obtain ⟨hn, ha, he⟩ := unique_frame p d h g x y hx hy f
    exact ⟨by cases h; cases g; simp_all only, he⟩
  · rintro ⟨rfl,rfl⟩
    rfl

end
end QRCS.RCS.Fresh
