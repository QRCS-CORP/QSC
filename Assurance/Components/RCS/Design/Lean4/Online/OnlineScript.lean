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

/-! RCS-06. Reduce the encryption view to distinct, charged block queries. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Online
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

/-- Empty chunks advance the authenticated history without a block request. -/
def blockTree {L : ℕ} {p : Profile} (F : Table L p) : Tree p → Script
  | .done _ g => .done g
  | .issue _ h q l r next =>
    let more := fun ct => blockTree F (next ct (if q then some (F (addr L h ct q)) else none))
    if l.length = 0 then more [] else .ask (cursor h).nonce l r more
  | .check _ _ _ _ reject => blockTree F reject

theorem script_same {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Table L p)
    (d : Rules) (w : Fuel) (s : Book) (a : Tree p) (b : Bool) (ok : Admitted p d w s a) :
    observe P F b a = runScript P b (blockTree F a) := by
  induction a generalizing w s with
  | done => rfl
  | check _ _ _ _ reject ih =>
    rw [Admitted] at ok
    exact ih _ _ ok.2.2.2.2.2.2
  | issue t h q l r next ih =>
    rw [Admitted] at ok
    obtain ⟨_, _, eq, _, _, _, _, _, tail⟩ := ok
    let ct := crypt P (cursor h).nonce (choose b l r)
    have size : ct.length = l.length := (crypt_length ..).trans (choice_size _ _ _ eq)
    have recEq := ih ct _ _ _ (tail ct size (F (addr L h ct q)))
    rw [observe, blockTree]
    dsimp only
    by_cases empty : l.length = 0
    · rw [ite_eq_left empty]
      have emptyCT : ct = [] := List.eq_nil_of_length_eq_zero (size.trans empty)
      unfold ct at recEq emptyCT
      rw [emptyCT] at recEq ⊢
      exact recEq
    · rw [ite_eq_right empty]
      exact recEq

theorem script_distinct {L : ℕ} {p : Profile} (F : Table L p)
    (d : Rules) (w : Fuel) (s : Book) (a : Tree p) (ok : Admitted p d w s a) :
    Distinct w.blocks s.ranges (blockTree F a) := by
  induction a generalizing w s with
  | done => trivial
  | check t h x tag reject ih =>
    rw [Admitted] at ok
    exact ih (debit w t (bill h x.length true)) (afterCheck s h) ok.2.2.2.2.2.2
  | issue t h q l r next ih =>
    rw [Admitted] at ok
    obtain ⟨legal, _, eq, fresh, _, cap, _, _, tail⟩ := ok
    have go (ct : Bytes) (hc : ct.length = l.length) :=
      ih ct _ _ _ (tail ct hc (F (addr L h ct q)))
    rw [blockTree]
    dsimp only
    split
    · rename_i zero
      have z := go [] zero.symm
      simpa only [afterIssue, List.length_nil, ↓reduceIte, disclose, zero,
        (charge_zero 0).mpr rfl, Nat.sub_zero] using z
    · rename_i nz
      rw [Distinct]
      refine ⟨eq, legal.2.2.2.2.2, cap, fresh nz, ?_⟩
      intro ct hc
      have z := go ct hc
      simpa only [afterIssue, disclose, hc, ite_eq_right nz] using z

theorem charged_trace {L : ℕ} {p : Profile} (F : Table L p) (P : ℕ → Block)
    (d : Rules) (w : Fuel) (a : Tree p) (b : Bool) (ok : Admitted p d w initial a) :
    let tr := scriptTrace P b (blockTree F a)
    tr.Nodup ∧ tr.length ≤ w.blocks ∧ ∀ k ∈ tr, k < 2^256 :=
  trace_distinct _ _ _ (script_distinct F d w initial a ok) P b

end
end QRCS.RCS.Online
