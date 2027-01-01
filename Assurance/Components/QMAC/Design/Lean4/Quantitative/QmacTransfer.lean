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

import QmacRows

/-! QSA-LEAN-06. Lift every adaptive test to the public byte interface.
The hypothesis compares whole responses with one stable uniform function.
The reduction never samples H and F under separate master keys. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.QMAC.Quant
open QRCS.QMAC.Auth
open QRCS.Quantitative
noncomputable section

inductive Reader (I : Type) where
  | stop (bit : Bool)
  | ask (i : I) (blocks : ℕ) (next : Reply → Reader I)

variable {I C : Type}

def observe (R : I → Reply) : Reader I → Bool
  | .stop b => b
  | .ask i _ next => observe R (next (R i))

inductive Charged : ℕ → ℕ → Reader I → Prop where
  | stop {r b : ℕ} {bit : Bool} : Charged r b (.stop bit)
  | ask {r b n limit : ℕ} {i : I} {next : Reply → Reader I}
      (cost : n + b ≤ limit) (branches : ∀ z, Charged r b (next z)) :
      Charged (r + 1) limit (.ask i n next)

def translate : Test I → Reader I
  | .result b => .stop b
  | .query i n next => .ask i n (fun z => translate (next (replies.symm z)))

def liftTest (s : C → Test I) : C → Reader I := fun c => translate (s c)

private theorem same_answers (T : Table I) (s : Test I) :
    observe (encodeTable T) (translate s) = run T s := by
  induction s with
  | result b => rfl
  | query i n next ih =>
    have h : replies.symm (encodeTable T i) = T i := replies.symm_apply_apply _
    rw [translate, observe, h, run]
    exact ih _

theorem same_cost {r b : ℕ} (s : Test I) (h : Limited r b s) :
    Charged r b (translate s) := by
  induction h with
  | result => exact .stop
  | query cost _ ih =>
    rw [translate]
    exact .ask cost (fun z => ih (replies.symm z))

/-- Both experiments use one uniform independent tape for the entire strategy. -/
def rowGap (E : Environment) (u : Inputs I) (s : C → Reader I) : ℚ :=
  |prob (fun z : C × Word 32 => observe (rowTable E u z.2) (s z.1) = true) -
   prob (fun z : C × (I → Reply) => observe z.2 (s z.1) = true)|

/-- Open primitive hypothesis over tests of the joint byte response.
Eligibility includes all costs other than the two explicit counters. -/
def RowPRF (E : Environment) (u : Inputs I) (ok : (C → Reader I) → Prop)
    (r b : ℕ) (ε : ℚ) : Prop :=
  0 ≤ ε ∧ ∀ s, ok s → (∀ c, Charged r b (s c)) → rowGap E u s ≤ ε

theorem same_gap (E : Environment) (u : Inputs I) (s : C → Test I) :
    rowGap E u (liftTest s) = advantage (derivePair E) u s := by
  have a := transport (Equiv.prodCongr (Equiv.refl C) words32)
    (fun z : C × Word 32 => observe (rowTable E u z.2) (liftTest s z.1) = true)
  have b := transport (Equiv.prodCongr (Equiv.refl C) (tables I))
    (fun z : C × (I → Reply) => observe z.2 (liftTest s z.1) = true)
  change prob (fun z : C × Block =>
    observe (rowTable E u (writeWord z.2)) (translate (s z.1)) = true) = _ at a
  change prob (fun z : C × Table I =>
    observe (encodeTable z.2) (translate (s z.1)) = true) = _ at b
  simp only [← key_rows u E, same_answers] at a
  simp only [same_answers] at b
  unfold rowGap advantage
  rw [← a, ← b]

theorem toJoint (E : Environment) (u : Inputs I) (ok : (C → Reader I) → Prop)
    (r b : ℕ) (ε : ℚ) (h : RowPRF E u ok r b ε) :
    JointPRF (derivePair E) u (fun s => ok (liftTest s)) r b ε := by
  refine ⟨h.1, ?_⟩
  intro s eligible bounded
  rw [← same_gap]
  exact h.2 _ eligible (fun c => same_cost _ (bounded c))

theorem transfer :
    (∀ {I : Type} (T : Table I) (s : Test I),
      observe (encodeTable T) (translate s) = run T s) ∧
    (∀ {I : Type} {r b : ℕ} (s : Test I), Limited r b s → Charged r b (translate s)) ∧
    (∀ {I C : Type} (E : Environment) (u : Inputs I) (s : C → Test I),
      rowGap E u (liftTest s) = advantage (derivePair E) u s) ∧
    (∀ {I C : Type} (E : Environment) (u : Inputs I) (ok : (C → Reader I) → Prop)
      (r b : ℕ) (ε : ℚ), RowPRF E u ok r b ε →
      JointPRF (derivePair E) u (fun s => ok (liftTest s)) r b ε) :=
  ⟨@same_answers, @same_cost, @same_gap, @toJoint⟩

end
end QRCS.QMAC.Quant
