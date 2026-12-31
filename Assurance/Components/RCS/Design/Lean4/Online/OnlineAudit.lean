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

import OnlineGame

/-! RCS-06. Count every checkpoint, verification and replayed prefix in the online test. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Online
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

/-- The tag distinguisher supplies its own independent encryption schedule.
A nonfinal chunk does not query the tag oracle. -/
def onlineTest {p : Profile} (L : ℕ) (P : ℕ → Block) (b : Bool) :
    Tree p → Audit (Node L) (Tag p)
  | .done _ _ => .stop
  | .issue _ h q l r next =>
    let x := crypt P (cursor h).nonce (choose b l r)
    if q then .issue (addr L h x true) (fun t => onlineTest L P b (next x (some t)))
    else onlineTest L P b (next x none)
  | .check _ h x t reject =>
    .guess (addr L h x true) t (onlineTest L P b reject)

theorem online_same {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Table L p)
    (b : Bool) (seen : List (Node L)) (a : Tree p) :
    accepted P F b seen a ↔ hit F seen (onlineTest L P b a) := by
  induction a generalizing seen with
  | done => rfl
  | issue t h q l r next ih =>
    cases q <;> simp only [accepted, onlineTest, hit, Bool.false_eq_true, ↓reduceIte]
    · exact ih _ _ _
    · exact ih _ _ _
  | check _ h x t reject ih =>
    simp only [accepted, onlineTest, hit]
    split
    · rename_i yes
      exact iff_of_true trivial (Or.inl yes)
    · rename_i no
      rw [or_iff_right no]
      exact ih seen

def Checkpoint (p : Profile) (d : Rules) (k : History) : Prop :=
  ∃ h x, k = extend h (.chunk x true) ∧ LegalCall p d h x.length true

/-- Each access is a legal finalization. A check must use the full issued
prefix and a new terminal history. Charge its full path even if repeated. -/
def Budget {L : ℕ} {p : Profile} (d : Rules) (h v bytes : ℕ) (issued : List History) :
    Audit (Node L) (Tag p) → Prop
  | .stop => True
  | .issue i next =>
    0 < h ∧ mass i.val ≤ bytes ∧ Checkpoint p d i.val ∧
    ∀ t, Budget (p := p) d (h - 1) v (bytes - mass i.val) (i.val :: issued) (next t)
  | .guess i _ next =>
    0 < v ∧ mass i.val ≤ bytes ∧ i.val ∉ issued ∧
    (∃ g x, i.val = extend g (.chunk x true) ∧ LegalCall p d g x.length true ∧
      ∀ xs y, (xs ++ [Event.chunk y true]).IsPrefix g.calls →
        (⟨g.nonce, xs ++ [.chunk y true]⟩ : History) ∈ issued) ∧
    Budget (p := p) d h (v - 1) (bytes - mass i.val) issued next

theorem online_budget {p : Profile} (L : ℕ) (P : ℕ → Block) (b : Bool)
    (d : Rules) (w : Fuel) (s : Book) (a : Tree p) (R : ℕ)
    (bound : w.bytes ≤ L) (large : w.bytes ≤ R) (ok : Admitted p d w s a) :
    Budget (p := p) d w.issues w.checks R s.issued (onlineTest L P b a) := by
  induction a generalizing w s R with
  | done => trivial
  | issue t h q l r next ih =>
    rw [Admitted] at ok
    obtain ⟨legal, _, eq, _, pos, _, bytes, _, tail⟩ := ok
    let x := crypt P (cursor h).nonce (choose b l r)
    have size : x.length = l.length := (crypt_length ..).trans (choice_size _ _ _ eq)
    have step (tag : Tag p) := ih x _ _ _ (R - bill h l.length q)
      ((Nat.sub_le _ _).trans bound) (Nat.sub_le_sub_right large _) (tail x size tag)
    cases q with
    | false =>
      simp only [onlineTest, Bool.false_eq_true, ↓reduceIte]
      exact ih x none (disclose w t l.length (bill h l.length false) false) (afterIssue s h x false) R
        ((Nat.sub_le _ _).trans bound) ((Nat.sub_le _ _).trans large)
        (tail x size (fun _ => 0))
    | true =>
      have cap : bill h x.length true ≤ L := by rw [size]; exact bytes.trans bound
      simp only [onlineTest, ↓reduceIte, Budget]
      rw [recover L h x true legal.1 cap, bill_exact, size]
      exact ⟨pos, bytes.trans large, ⟨h,x,rfl,by rwa [size]⟩, step⟩
  | check t h x tag reject ih =>
    rw [Admitted] at ok
    obtain ⟨legal, auth, fresh, pos, bytes, _, tail⟩ := ok
    simp only [onlineTest, Budget]
    rw [recover L h x true legal.1 (bytes.trans bound), bill_exact]
    refine ⟨pos, bytes.trans large, fresh, ⟨h,x,rfl,legal,auth.2⟩, ?_⟩
    exact ih (debit w t (bill h x.length true)) (afterCheck s h) _
      ((Nat.sub_le _ _).trans bound) (Nat.sub_le_sub_right large _) tail

theorem bounded_guesses {L : ℕ} {p : Profile} (d : Rules) (h v bytes : ℕ)
    (issued : List History) (a : Audit (Node L) (Tag p))
    (ok : Budget (p := p) d h v bytes issued a) : Attempts v a := by
  induction a generalizing h v bytes issued with
  | stop => trivial
  | issue i next ih =>
    rw [Budget] at ok
    rw [Attempts]
    exact fun t => ih t _ _ _ _ (ok.2.2.2 t)
  | guess i t next ih =>
    rw [Budget] at ok
    rw [Attempts]
    exact ⟨ok.1, ih _ _ _ _ ok.2.2.2.2⟩

theorem online_ideal {L : ℕ} {p : Profile} (d : Rules) (h v bytes : ℕ)
    (a : Audit (Node L) (Tag p)) (ok : Budget (p := p) d h v bytes [] a) :
    prob (fun F : Table L p => hit F [] a) ≤ (v : ℚ) / 2^(8 * tagBytes p) := by
  have cap := bounded_guesses (p := p) _ _ _ _ _ _ ok
  have hy := ideal_auth v a cap
  rw [show Nat.card (Tag p) = _ from word_card (tagBytes p), Nat.cast_pow, Nat.cast_ofNat] at hy
  exact hy

end
end QRCS.RCS.Online
