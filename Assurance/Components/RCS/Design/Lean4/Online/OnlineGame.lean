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

import OnlineChain

/-! RCS-06. Fixed public schedules and adaptive histories. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Online
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

structure Rules where
  info : Bytes
  host : Host
  schedule : ℕ → List Shape

/-- Only customization enters joint key expansion. -/
def context (d : Rules) : Domain := ⟨d.info, d.host, [], fun _ => 0⟩

def Parameters (p : Profile) (d : Rules) (w : Fuel) : Prop :=
  d.info.length ≤ sizeMax d.host / 8 ∧ w.blocks ≤ 2^256 ∧ 0 < tagBytes p

def Within (p : Profile) (host : Host) (c : Cursor) (n : ℕ) (q : Bool) : Prop :=
  c.total + n ≤ 2^64 - 42 ∧ space p ⟨n,q,0⟩ ≤ sizeMax host ∧ c.nonce + charge n < 2^256

def Guards (p : Profile) (host : Host) (c : Cursor) : List Event → Prop
  | [] => True
  | x :: xs =>
    (match x with
      | .aad a => a.length < 2^32
      | .chunk b q => Within p host c b.length q) ∧
    Guards p host (stepCursor c x) xs

def LegalCall (p : Profile) (d : Rules) (h : History) (n : ℕ) (q : Bool) : Prop :=
  h.nonce < 2^256 ∧
  (h.calls.map shape ++ [Shape.chunk n q]).IsPrefix (d.schedule h.nonce) ∧
  Guards p d.host ⟨h.nonce,0⟩ h.calls ∧ Within p d.host (cursor h) n q

/-- One sender tip per nonce. A receiver needs an issued prefix for every
previously authorized checkpoint in the same session. -/
structure Book where
  sent : ℕ → List Event
  issued : List History
  closed : List ℕ
  ranges : Ledger

def initial : Book := ⟨fun _ => [], [], [], []⟩

def atTip (s : Book) (h : History) : Prop :=
  ∃ aa : List Bytes, h.calls = s.sent h.nonce ++ aa.map Event.aad

def authorized (s : Book) (h : History) : Prop :=
  h.nonce ∉ s.closed ∧ ∀ xs y, (xs ++ [Event.chunk y true]).IsPrefix h.calls →
    (⟨h.nonce, xs ++ [.chunk y true]⟩ : History) ∈ s.issued

def afterIssue (s : Book) (h : History) (x : Bytes) (q : Bool) : Book :=
  let k := extend h (.chunk x q)
  ⟨Function.update s.sent h.nonce k.calls, if q then k :: s.issued else s.issued, s.closed,
    if x.length = 0 then s.ranges else ((cursor h).nonce, charge x.length) :: s.ranges⟩

def afterCheck (s : Book) (h : History) : Book :=
  {s with closed := h.nonce :: s.closed}

/-- Include every authenticated prefix byte and one unit per call. -/
def bill (h : History) (n : ℕ) (q : Bool) : ℕ :=
  mass h + 1 + (32 + n + if q then 8 else 0)

theorem bill_exact (h : History) (x : Bytes) (q : Bool) :
    mass (extend h (.chunk x q)) = bill h x.length q := by
  rw [mass_extend]
  cases q <;> simp [frame, bill, suffix, little_length, Nat.add_assoc]

def disclose (w : Fuel) (work n len : ℕ) (q : Bool) : Fuel :=
  ⟨w.issues - q.toNat, w.checks, w.blocks - charge n, w.bytes - len, w.time - (work + 1)⟩

/-- Each issue encrypts a chunk. Only a checkpoint discloses a tag. -/
inductive Tree (p : Profile) where
  | done (work : ℕ) (guess : Bool)
  | issue (work : ℕ) (h : History) (q : Bool) (l r : Bytes)
      (next : Bytes → Option (Tag p) → Tree p)
  | check (work : ℕ) (h : History) (ct : Bytes) (t : Tag p) (reject : Tree p)

/-- All branches meet their budgets. A failed verification disposes that
receiver. Checks are submitted after the external replay filter. -/
def Admitted (p : Profile) (d : Rules) (w : Fuel) (s : Book) : Tree p → Prop
  | .done t _ => t + 1 ≤ w.time
  | .issue t h q l r next =>
    LegalCall p d h l.length q ∧ atTip s h ∧ l.length = r.length ∧
    (l.length ≠ 0 → unused s.ranges (cursor h).nonce (charge l.length)) ∧
    q.toNat ≤ w.issues ∧ charge l.length ≤ w.blocks ∧ bill h l.length q ≤ w.bytes ∧
    t + 1 ≤ w.time ∧ ∀ x : Bytes, x.length = l.length → ∀ tag : Tag p,
      Admitted p d (disclose w t l.length (bill h l.length q) q)
        (afterIssue s h x q) (next x (if q then some tag else none))
  | .check t h x _ reject =>
    LegalCall p d h x.length true ∧ authorized s h ∧ extend h (.chunk x true) ∉ s.issued ∧
    0 < w.checks ∧ bill h x.length true ≤ w.bytes ∧ t + 1 ≤ w.time ∧
    Admitted p d (debit w t (bill h x.length true)) (afterCheck s h) reject

abbrev Table (L : ℕ) (p : Profile) := Node L → Tag p

def addr (L : ℕ) (h : History) (x : Bytes) (q : Bool) := index L (extend h (.chunk x q))

theorem recover (L : ℕ) (h : History) (x : Bytes) (q : Bool)
    (hn : h.nonce < 2^256) (cap : bill h x.length q ≤ L) :
    (addr L h x q).val = extend h (.chunk x q) :=
  index_exact _ _ hn (by rwa [bill_exact])

def observe {p : Profile} {L : ℕ} (P : ℕ → Block) (F : Table L p) (b : Bool) : Tree p → Bool
  | .done _ g => g
  | .issue _ h q l r next =>
    let ct := crypt P (cursor h).nonce (choose b l r)
    observe P F b (next ct (if q then some (F (addr L h ct q)) else none))
  | .check _ _ _ _ reject => observe P F b reject

/-- Successful guesses are absorbing. Only disclosed checkpoint histories
are in the replay set. No check reveals quarantined data. -/
def accepted {p : Profile} {L : ℕ} (P : ℕ → Block) (F : Table L p) (b : Bool)
    (seen : List (Node L)) : Tree p → Prop
  | .done _ _ => False
  | .issue _ h q l r next =>
    let ct := crypt P (cursor h).nonce (choose b l r)
    let i := addr L h ct q
    accepted P F b (if q then i :: seen else seen)
      (next ct (if q then some (F i) else none))
  | .check _ h ct t reject =>
    let i := addr L h ct true
    if i ∉ seen ∧ F i = t then True else accepted P F b seen reject

end
end QRCS.RCS.Online
