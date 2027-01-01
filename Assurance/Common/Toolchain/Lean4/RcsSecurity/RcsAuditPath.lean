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

import RcsIntegration

/-!
QSA-LEAN-15. Compare two tag services along a finite adaptive audit.
The schedule follows the rejection continuation at guesses. A disclosed
tag is compared in full. A submitted tag needs only the same match bit.
-/

set_option autoImplicit false
set_option exponentiation.threshold 2048
set_option maxHeartbeats 1400000
namespace QRCS.RcsSecurity
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
open QRCS.Integration QRCS.Keccak QRCS.SP800185
open QRCS.RCS
noncomputable section

/-- The rejection path includes every submitted check, even if an earlier
check would already have counted as a success. -/
def path {I T : Type} (F : I → T) : Audit I T → List I
  | .stop => []
  | .issue i next => i :: path F (next (F i))
  | .guess i _ next => i :: path F next

/-- Only disclosed values and guess comparisons matter to this event. -/
def Aligned {I T : Type} (F G : I → T) : Audit I T → Prop
  | .stop => True
  | .issue i next => F i = G i ∧ Aligned F G (next (F i))
  | .guess i t next => (F i = t ↔ G i = t) ∧ Aligned F G next

/-- Pathwise agreement preserves the first fresh acceptance, including
the exclusion of any previously disclosed address. -/
theorem auditLaw :
    ∀ {I T : Type} (F G : I → T) (a : Audit I T), Aligned F G a →
      path F a = path G a ∧ ∀ seen : List I, hit F seen a ↔ hit G seen a := by
  intro I T F G a
  induction a with
  | stop => intro _; exact ⟨rfl, fun _ => Iff.rfl⟩
  | issue i next ih =>
    intro h
    rw [Aligned] at h
    have e := ih (F i) h.2
    constructor
    · rw [path, path, ← h.1, e.1]
    · intro s
      rw [hit, hit, ← h.1]
      exact e.2 (i :: s)
  | guess i t next ih =>
    intro h
    rw [Aligned] at h
    have e := ih h.2
    constructor
    · rw [path, path, e.1]
    · intro s
      rw [hit, hit]
      exact or_congr (and_congr Iff.rfl h.1) (e.2 s)

/-- Bounds on every path, with one charge per address even for repeats. -/
def Metered {I T : Type} (size : I → Nat) (h v b : Nat) (a : Audit I T) : Prop :=
  ∀ F : I → T, (path F a).length ≤ h + v ∧ ((path F a).map size).sum ≤ b

/-- Fresh records pay for the full authenticated byte string. -/
theorem freshMeter :
    ∀ (p : Profile) (L h v b : Nat) (a : Audit (Addr L) (Tag p)),
      AuditBudget (p := p) h v b a →
      Metered (fun i => (raw i).length) h v b a := by
  intro p L h v b a
  induction a generalizing h v b with
  | stop => intro _ F; simp [path]
  | issue i next ih =>
    intro ok F
    rw [AuditBudget] at ok
    obtain ⟨pos, cap, branches⟩ := ok
    obtain ⟨calls, bytes⟩ := ih (F i) _ _ _ (branches (F i)) F
    simp only [path, List.length_cons, List.map_cons, List.sum_cons]
    constructor <;> omega
  | guess i t next ih =>
    intro ok F
    rw [AuditBudget] at ok
    obtain ⟨pos, cap, rest⟩ := ok
    obtain ⟨calls, bytes⟩ := ih _ _ _ rest F
    simp only [path, List.length_cons, List.map_cons, List.sum_cons]
    constructor <;> omega

/-- Retained records pay for all frames and event counts of each history,
including prefixes shared by several queried checkpoints. -/
theorem retainedMeter :
    ∀ (p : Profile) (L : Nat) (d : Online.Rules) (h v b : Nat)
      (issued : List Online.History) (a : Audit (Online.Node L) (Tag p)),
      Online.Budget (p := p) d h v b issued a →
      Metered (fun i => Online.mass i.val) h v b a := by
  intro p L d h v b issued a
  induction a generalizing h v b issued with
  | stop => intro _ F; simp [path]
  | issue i next ih =>
    intro ok F
    rw [Online.Budget] at ok
    obtain ⟨pos, cap, _, branches⟩ := ok
    obtain ⟨calls, bytes⟩ := ih (F i) _ _ _ _ (branches (F i)) F
    simp only [path, List.length_cons, List.map_cons, List.sum_cons]
    constructor <;> omega
  | guess i t next ih =>
    intro ok F
    rw [Online.Budget] at ok
    obtain ⟨pos, cap, _, _, rest⟩ := ok
    obtain ⟨calls, bytes⟩ := ih _ _ _ _ rest F
    simp only [path, List.length_cons, List.map_cons, List.sum_cons]
    constructor <;> omega

/-- Each side keeps its entire oracle distribution. The joint sample
can correlate the two tables but cannot change the law of either one. -/
structure Coupling {I T A : Type} (source : A → I → T) where
  n : Nat
  positive : 0 < n
  left : Fin n → A
  right : Fin n → (I → T)
  leftLaw : ∀ f : A → Prop, prob (fun j => f (left j)) = prob f
  rightLaw : ∀ f : (I → T) → Prop, prob (fun j => f (right j)) = prob f

def mismatch {I T A : Type} {source : A → I → T} (c : Coupling source)
    (a : Audit I T) : ℚ :=
  prob (fun j => ¬Aligned (source (c.left j)) (c.right j) a)

/-- Full marginal laws and the path disagreement event suffice for the
ideal comparison. There is no independence assumption between queries. -/
theorem couplingLaw :
    ∀ {I T A : Type} (source : A → I → T) (c : Coupling source)
      (a : Audit I T) (seen : List I),
      |prob (fun x : A => hit (source x) seen a) -
        prob (fun G : I → T => hit G seen a)| ≤ mismatch c a := by
  intro I T A source c a seen
  rw [← c.leftLaw (fun x => hit (source x) seen a), ← c.rightLaw (fun G => hit G seen a)]
  unfold mismatch
  apply prob_couple
  intro j h
  exact (auditLaw (source (c.left j)) (c.right j) a (not_not.mp h)).2 seen

end
end QRCS.RcsSecurity
