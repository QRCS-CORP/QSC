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

import OnlineHybrid

/-! RCS-06. Average the two bits and independent finite strategy tapes. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Online
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

def success (p : Profile) (e : Family) (d : Rules) (w : Fuel) (a : Tree p) : ℚ :=
  avg (fun b : Bool => prob (fun m : Master p =>
    let k := joint p e (context d) m
    observe (blockOracle p k.1) (chainTag p e k.2 (L := w.bytes)) b a = b))

theorem fair_success (p : Profile) (e : Family) (d : Rules) (w : Fuel) (a : Tree p) :
    success p e d w a =
      (guessRate p e d w a true + (1 - guessRate p e d w a false)) / 2 := by
  unfold success
  rw [fair_mean, guessRate, guessRate, ← prob_not]
  simp only [privacyTest, Bool.not_eq_true]

theorem fixed_tape (p : Profile) (e : Family) (d : Rules) (w : Fuel) (r : Price)
    (c : Tests p w) (g : Loss) (a : Tree p)
    (domain : Parameters p d w) (safe : Admitted p d w initial a)
    (cov : Covers p e w r c a) (hyp : Hypotheses p e d w r c g) :
    |success p e d w a - 1/2| ≤ min (1/2) (privacyLoss w g) ∧
    (∀ b, acceptRate p e d w a b ≤ min 1 (authLoss p w g)) := by
  refine ⟨?_,fun b => le_min (prob_range _).2 (accept_step p e d w r c g a b safe cov hyp)⟩
  have range (b : Bool) : 0 ≤ guessRate p e d w a b ∧ guessRate p e d w a b ≤ 1 :=
    prob_range _
  have hide := fun b => abs_le.mp (privacy_step p e d w r c g a b domain safe cov hyp)
  rw [fair_success]
  apply le_min
  · apply abs_le.mpr
    constructor <;> linarith [range true, range false]
  · apply abs_le.mpr
    constructor <;> linarith [hide true, hide false]

variable {C : Type} [Finite C]

def privacy (p : Profile) (e : Family) (d : Rules) (w : Fuel) (A : C → Tree p) : ℚ :=
  |avg (fun x => success p e d w (A x)) - 1/2|

def forgery (p : Profile) (e : Family) (d : Rules) (w : Fuel) (A : C → Tree p) (b : Bool) : ℚ :=
  avg (fun x => acceptRate p e d w (A x) b)

theorem online_bounds [Nonempty C] (p : Profile) (e : Family) (d : Rules) (w : Fuel)
    (r : Price) (c : Tests p w) (g : Loss) (A : C → Tree p)
    (domain : Parameters p d w) (safe : ∀ x, Admitted p d w initial (A x))
    (cov : ∀ x, Covers p e w r c (A x)) (hyp : Hypotheses p e d w r c g) :
    (∀ x, Pays r (workLimit r w) (A x)) ∧
    privacy p e d w A ≤ min (1/2) (privacyLoss w g) ∧
    (∀ b, forgery p e d w A b ≤ min 1 (authLoss p w g)) := by
  have hx := fun x => fixed_tape p e d w r c g (A x) domain (safe x) (cov x) hyp
  refine ⟨fun x => pays_all _ _ _ _ _ _ (safe x), ?_,
    fun b => avg_bound _ _ (fun x => (hx x).2 b)⟩
  unfold privacy
  simpa only [avg_const] using avg_gap (fun x => success p e d w (A x))
    (fun _ => 1/2) (min (1/2) (privacyLoss w g)) (fun x => (hx x).1)

end
end QRCS.RCS.Online
