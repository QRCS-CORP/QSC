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

import FreshGame
import FreshIdeal
import FreshMass

/-! RCS-05. The integrity reduction uses exactly one full-tag oracle
call per issued record or check, including all repeated addresses. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Fresh
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter
noncomputable section

/-- Simulate encryption locally. At each check, compare the full candidate
and follow the rejection continuation until the first fresh match. -/
def audit {p : Profile} (L : ℕ) (P : ℕ → Block) (b : Bool) :
    Plan p → Audit (Addr L) (Tag p)
  | .done _ _ => .stop
  | .issue _ h l r next =>
    let ct := crypt P h.nonce (choose b l r)
    .issue (location L h ct) (fun t => audit L P b (next ct t))
  | .check _ h ct t next =>
    .guess (location L h ct) t (audit L P b (next none))

/-- First fresh acceptance by the receiver, before any plaintext from
a fresh verification is needed. -/
def first {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Oracle L p) (b : Bool)
    (s : List (Addr L)) : Plan p → Prop
  | .done _ _ => False
  | .issue _ h l r next =>
    let ct := crypt P h.nonce (choose b l r)
    let i := location L h ct
    first P F b (i :: s) (next ct (F i))
  | .check _ h ct t next =>
    let i := location L h ct
    if i ∉ s ∧ F i = t then True else first P F b s (next none)

/-- The audit detects the same first acceptance on every oracle tape. -/
theorem first_eq {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Oracle L p) (b : Bool)
    (s : List (Addr L)) (a : Plan p) : first P F b s a ↔ hit F s (audit L P b a) := by
  induction a generalizing s with
  | done => simp only [first, audit, hit]
  | issue _ h l r next ih =>
    simp only [first, audit, hit]
    exact ih _ _ _
  | check _ h ct t next ih =>
    simp only [first, audit, hit]
    split
    · rename_i yes
      exact iff_of_true trivial (Or.inl yes)
    · rename_i no
      rw [or_iff_right no]
      exact ih none s

/-- Without a first fresh acceptance, every answer in the live and
always-rejecting games agrees on the same input and random tape. -/
theorem coupled {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Oracle L p) (b : Bool)
    (s : List (Addr L)) (a : Plan p) :
    ¬first P F b s a → play P F b true s a = play P F b false s a := by
  induction a generalizing s with
  | done => intro; rfl
  | issue _ h l r next ih =>
    simp only [first, play]
    exact ih _ _ _
  | check _ h ct t next ih =>
    intro no
    have miss : ¬(location L h ct ∉ s ∧ F (location L h ct) = t) := by
      intro yes
      exact no (by simp only [first, ite_eq_left yes])
    simp only [first, ite_eq_right miss] at no
    simp only [play, true_and, Bool.false_eq_true, false_and, ite_eq_right miss, ↓reduceIte]
    exact ih none s no

/-- The budget charges the raw authenticated transcript bytes of each
oracle input on every branch, in addition to both query counts. -/
def AuditBudget {L : ℕ} {p : Profile} (h v bytes : ℕ) :
    Audit (Addr L) (Tag p) → Prop
  | .stop => True
  | .issue i next =>
    0 < h ∧ (raw i).length ≤ bytes ∧
      ∀ t, AuditBudget (p := p) (h - 1) v (bytes - (raw i).length) (next t)
  | .guess i _ next =>
    0 < v ∧ (raw i).length ≤ bytes ∧
      AuditBudget (p := p) h (v - 1) (bytes - (raw i).length) next

private theorem raw_length (L : ℕ) (h : Header) (ct : Bytes) (ok : volume h ct.length ≤ L) :
    (raw (location L h ct)).length = volume h ct.length := by
  unfold location
  rw [address_exact L _ (by rwa [encoded_length]), encoded_length]

theorem audit_budget {p : Profile} (L : ℕ) (P : ℕ → Block) (b : Bool) (d : Domain)
    (w : Fuel) (s : Ledger) (a : Plan p) (bound : w.bytes ≤ L) (ok : Safe p d w s a) :
    AuditBudget (p := p) w.issues w.checks w.bytes (audit L P b a) := by
  induction a generalizing w s with
  | done => trivial
  | issue work h l r next ih =>
    rw [Safe] at ok
    obtain ⟨_, eq, _, pos, _, bytes, _, tail⟩ := ok
    let ct := crypt P h.nonce (choose b l r)
    have size : ct.length = l.length := (crypt_length ..).trans (choice_size _ _ _ eq)
    have len := raw_length L h ct (by rw [size]; exact bytes.trans bound)
    rw [size] at len
    simp only [audit, AuditBudget]
    rw [len]
    refine ⟨pos, bytes, fun t => ?_⟩
    exact ih ct t _ _ ((Nat.sub_le _ _).trans bound) (tail ct size t)
  | check work h ct t next ih =>
    rw [Safe] at ok
    obtain ⟨_, pos, bytes, _, tail⟩ := ok
    simp only [audit, AuditBudget]
    rw [raw_length L h ct (bytes.trans bound)]
    exact ⟨pos, bytes, ih none _ _ ((Nat.sub_le _ _).trans bound) (tail none)⟩

private theorem budget_attempts {L : ℕ} {p : Profile} (h v bytes : ℕ)
    (a : Audit (Addr L) (Tag p)) (ok : AuditBudget (p := p) h v bytes a) :
    Attempts v a := by
  induction a generalizing h v bytes with
  | stop => trivial
  | issue _ _ ih =>
    rw [AuditBudget] at ok
    rw [Attempts]
    exact fun t => ih t _ _ _ (ok.2.2 t)
  | guess _ _ _ ih =>
    rw [AuditBudget] at ok
    rw [Attempts]
    exact ⟨ok.1, ih _ _ _ ok.2.2⟩

theorem attempts {p : Profile} (L : ℕ) (P : ℕ → Block) (b : Bool) (d : Domain)
    (w : Fuel) (s : Ledger) (a : Plan p) (bound : w.bytes ≤ L) (ok : Safe p d w s a) :
    Attempts w.checks (audit L P b a) :=
  budget_attempts (p := p) _ _ _ _ (audit_budget L P b d w s a bound ok)

end
end QRCS.RCS.Fresh
