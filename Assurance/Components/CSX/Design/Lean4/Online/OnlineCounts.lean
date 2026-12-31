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

import OnlinePolicy

/-! CSX-06. Charge actual terminal decisions up to and including the first
successful fresh check. A prefix is billed at every access, even on failure. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.CSX.Online
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
noncomputable section

structure Usage where
  genuine : ℕ
  attempts : ℕ
  replayed : ℕ
  success : Bool

def usage {L : ℕ} {p : Profile} (F : Table L p) : Audit (Node L) (Tag p) → Usage
  | .stop => ⟨0,0,0,false⟩
  | .issue i next =>
    let u := usage F (next (F i))
    ⟨u.genuine + 1, u.attempts, mass i.val + u.replayed, u.success⟩
  | .guess i t next =>
    if F i = t then ⟨0,1,mass i.val,true⟩ else
      let u := usage F next
      ⟨u.genuine, u.attempts + 1, mass i.val + u.replayed, u.success⟩

private theorem charged {L : ℕ} {p : Profile} (F : Table L p) (d : Rules)
    (h v bytes : ℕ) (issued : List History) (a : Audit (Node L) (Tag p))
    (ok : Budget (p := p) d h v bytes issued a) :
    let u := usage F a
    u.genuine ≤ h ∧ u.attempts ≤ v ∧ u.replayed ≤ bytes ∧
      u.success.toNat ≤ u.attempts ∧ (u.success = true ↔ matchesTag F a) := by
  induction a generalizing h v bytes issued with
  | stop => simp [usage, matchesTag]
  | issue i next ih =>
    rw [Budget] at ok
    obtain ⟨pos, room, _, step⟩ := ok
    obtain ⟨issues, checks, costs, succ, result⟩ := ih (F i) _ _ _ _ (step (F i))
    simp only [usage, matchesTag]
    exact ⟨by omega, checks, by omega, succ, result⟩
  | guess i t next ih =>
    rw [Budget] at ok
    obtain ⟨pos, room, _, _, step⟩ := ok
    by_cases same : F i = t
    · simp only [usage, matchesTag, same, ↓reduceIte, true_or, and_true]
      exact ⟨Nat.zero_le _,pos,room,le_rfl⟩
    · obtain ⟨issues, checks, costs, succ, result⟩ := ih _ _ _ _ step
      simp only [usage, matchesTag, same, ↓reduceIte, false_or]
      exact ⟨issues, by omega, by omega, by omega, result⟩

/-- Count genuine replies and checks separately. The first fresh success
is itself a charged attempt. No whole-history recomputation is free. -/
theorem actual_counts {p : Profile} (P : ℕ → Block) (d : Rules) (w : Fuel) (a : Tree p)
    (F : Table w.bytes p) (b : Bool) (ok : Admitted p d w initial a) :
    let u := usage F (onlineTest w.bytes P b a)
    u.genuine ≤ w.issues ∧ u.attempts ≤ w.checks ∧ u.replayed ≤ w.bytes ∧
      u.genuine + u.attempts ≤ w.issues + w.checks ∧
      u.success.toNat ≤ u.attempts ∧ (u.success = true ↔ accepted P F b [] a) := by
  have cap := online_budget w.bytes P b d w initial a w.bytes le_rfl le_rfl ok
  obtain ⟨ch, cv, cost, succ, result⟩ := charged F d _ _ _ _ _ cap
  exact ⟨ch, cv, cost, Nat.add_le_add ch cv, succ,
    result.trans (verification_exact P F b d w a le_rfl ok).symm⟩

end
end QRCS.CSX.Online
