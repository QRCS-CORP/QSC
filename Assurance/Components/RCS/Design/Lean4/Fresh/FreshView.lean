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
import FreshBlind

/-! RCS-05. The privacy simulator rejects all verification requests and
visits each counter at most once, even on adaptively chosen branches. -/

set_option autoImplicit false
namespace QRCS.RCS.Fresh
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter
noncomputable section

/-- A block-oracle distinguisher. Only the ciphertext selects the next
query. The tag key and the hidden challenge bit stay local to the simulator. -/
inductive Script where
  | done (g : Bool)
  | ask (nonce : ℕ) (l r : Bytes) (next : Bytes → Script)

/-- Supply the full tag locally on encryption. A verification query
takes the rejection branch without using the block oracle. -/
def script {L : ℕ} {p : Profile} (F : Oracle L p) : Plan p → Script
  | .done _ g => .done g
  | .issue _ h l r next =>
      .ask h.nonce l r (fun ct => script F (next ct (F (location L h ct))))
  | .check _ _ _ _ next => script F (next none)

/-- Real block oracle at the requested RCS counters. -/
def runScript (P : ℕ → Block) (b : Bool) : Script → Bool
  | .done g => g
  | .ask n l r next => runScript P b (next (crypt P n (choose b l r)))

/-- For a fresh counter each response may instead be taken from an ordered
tape. Keep the response tree but omit its public starting counters. -/
def erase : Script → View
  | .done g => .done g
  | .ask _ l r next => .ask l r (fun ct => erase (next ct))

theorem script_eq {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Oracle L p) (b : Bool)
    (s : List (Addr L)) (a : Plan p) :
    play P F b false s a = runScript P b (script F a) := by
  induction a generalizing s with
  | done => rfl
  | issue t h l r next ih =>
    rw [play, script, runScript]
    exact ih _ _ _
  | check t h ct tag next ih =>
    simp only [play, script, Bool.false_eq_true, false_and, ↓reduceIte]
    exact ih none _

/-- The full successor must be representable. Zero-block records still
reserve their identity through the ledger's starting-nonce check. -/
def Distinct (σ : ℕ) (s : Ledger) : Script → Prop
  | .done _ => True
  | .ask n l r next =>
    l.length = r.length ∧ n + charge l.length < 2^256 ∧ charge l.length ≤ σ ∧
    unused s n (charge l.length) ∧
    ∀ x : Bytes, x.length = l.length →
      Distinct (σ - charge l.length) ((n, charge l.length) :: s) (next x)

theorem distinct_script {L : ℕ} {p : Profile} (F : Oracle L p) (d : Domain)
    (w : Fuel) (s : Ledger) (a : Plan p) (ok : Safe p d w s a) :
    Distinct w.blocks s (script F a) := by
  induction a generalizing w s with
  | done => trivial
  | issue t h l r next ih =>
    rw [Safe] at ok
    obtain ⟨legal, len, fresh, _, cap, _, _, branches⟩ := ok
    rw [script, Distinct]
    refine ⟨len, legal.2.2.2.2.2.2, cap, fresh, ?_⟩
    intro ct hc
    exact ih ct _ _ _ (branches ct hc _)
  | check t h ct tag next ih =>
    rw [Safe] at ok
    exact ih none (debit w t (volume h ct.length)) s (ok.2.2.2.2 none)

theorem fits_script (σ : ℕ) (s : Ledger) (a : Script) (ok : Distinct σ s a) :
    FitsPad σ (erase a) := by
  induction a generalizing σ s with
  | done => trivial
  | ask n l r next ih =>
    rw [Distinct] at ok
    rw [erase, FitsPad]
    exact ⟨ok.1, ok.2.2.1, fun ct hc => ih _ _ _ (ok.2.2.2.2 ct hc)⟩

/-- Counter inputs of the RCS-03 draw loops on the observed branch. -/
def scriptTrace (P : ℕ → Block) (b : Bool) : Script → List ℕ
  | .done _ => []
  | .ask n l r next =>
    (draw P n (choose b l r).length).trace ++
      scriptTrace P b (next (crypt P n (choose b l r)))

private theorem trace_ledger (σ : ℕ) (s : Ledger) (a : Script) (ok : Distinct σ s a)
    (P : ℕ → Block) (b : Bool) :
    (scriptTrace P b a).Nodup ∧ (scriptTrace P b a).length ≤ σ ∧
      ∀ k ∈ scriptTrace P b a, k < 2^256 ∧ ∀ u ∈ s, ∀ j < u.2, k ≠ u.1 + j := by
  induction a generalizing σ s with
  | done => simp [scriptTrace]
  | ask n l r next ih =>
    rw [Distinct] at ok
    obtain ⟨len, bound, cap, fresh, branches⟩ := ok
    let ct := crypt P n (choose b l r)
    have size : ct.length = l.length := (crypt_length _ _ _).trans (choice_size b l r len)
    obtain ⟨nd, cost, prev⟩ := ih ct _ _ (branches ct size)
    rw [scriptTrace, (draw_spec _ _ _).2.1, choice_size b l r len]
    change (List.range' n (charge l.length) ++ scriptTrace P b (next ct)).Nodup ∧ _
    have witness (k : ℕ) (mem : k ∈ List.range' n (charge l.length)) :
        ∃ i < charge l.length, k = n + i := by
      obtain ⟨i, hi, rfl⟩ := List.mem_range'.mp mem
      exact ⟨i, hi, by rw [Nat.one_mul]⟩
    refine ⟨?_, ?_, ?_⟩
    · rw [List.nodup_append]
      refine ⟨List.nodup_range' 1, nd, ?_⟩
      intro k h₁ k' h₂ heq
      subst k'
      obtain ⟨i, hi, hk⟩ := witness k h₁
      exact (prev k h₂).2 _ List.mem_cons_self i hi hk
    · change (List.range' n (charge l.length) ++ scriptTrace P b (next ct)).length ≤ σ
      rw [List.length_append, List.length_range']
      omega
    · intro k hk
      rcases List.mem_append.mp hk with head | tail
      · obtain ⟨i, hi, rfl⟩ := witness k head
        exact ⟨by omega, fun u hu j hj => (fresh u hu).2 i hi j hj⟩
      · exact ⟨(prev k tail).1, fun u hu => (prev k tail).2 u (List.mem_cons_of_mem _ hu)⟩

theorem trace_distinct (σ : ℕ) (s : Ledger) (a : Script) (ok : Distinct σ s a)
    (P : ℕ → Block) (b : Bool) :
    (scriptTrace P b a).Nodup ∧ (scriptTrace P b a).length ≤ σ ∧
      ∀ k ∈ scriptTrace P b a, k < 2^256 := by
  obtain ⟨unique, cost, bound⟩ := trace_ledger σ s a ok P b
  exact ⟨unique, cost, fun k hk => (bound k hk).1⟩

end
end QRCS.RCS.Fresh
