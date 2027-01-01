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

import ScbDomains
import ScbTransfer

/-!
QSA-LEAN-14. Constrain each branch of the public strategy to complete
encoded inputs. Charge a whole block per absorb and another for each
additional squeeze block. Only answered queries enter the public trace.
-/

set_option autoImplicit false
set_option exponentiation.threshold 1024
set_option maxHeartbeats 1200000
namespace QRCS.ScbSecurity
open QRCS.SCB QRCS.SCB.Ideal QRCS.SCB.Model
open QRCS.Quantitative (Environment)
noncomputable section

/-- A strategy may adapt to all bytes it has seen. -/
def Clean (p : Profile) : Plan → Prop
  | .stop _ => True
  | .ask q k => Canonical p q.addr ∧ ∀ y : Bytes, Clean p (k y)

/-- Count rate blocks from the framed input and the requested prefix.
The first output block comes from the final absorption. -/
def blockCharge (p : Profile) (x : Query) : Nat :=
  x.addr.input.length / rate p + (x.want - 1) / rate p

private theorem blocksFit (p : Profile) (x : Query) :
    blockCharge p x * rate p ≤ cost x := by
  rw [blockCharge, Nat.add_mul]
  exact Nat.add_le_add (Nat.div_mul_le_self _ _)
    ((Nat.div_mul_le_self _ _).trans (Nat.sub_le _ _))

/-- Every recorded request has a unique domain given its bytes. The
public budget bounds the sum of block charges even with repeated reads. -/
theorem traceLaw :
    ∀ (d : Config) (T : Table) (b : Nat) (rows : List Bytes) (a : Plan),
      Clean d.p a →
      (∀ q ∈ (play d T b rows a).trace, Canonical d.p q.addr ∧
        (∀ u : Address, Canonical d.p u → q.addr.input = u.input → q.addr = u)) ∧
      ((play d T b rows a).trace.map (blockCharge d.p)).sum * rate d.p ≤ b := by
  intro d T b rows a
  induction rows generalizing T b a with
  | nil => cases a <;> simp [play]
  | cons r rs ih =>
    cases a with
    | stop v => simp [play]
    | ask x k =>
      intro clean
      rw [Clean] at clean
      by_cases h : legal d b x = true
      · have hc := (of_decide_eq_true (show decide (cost x ≤ b ∧
            (x.addr.domain = .digest → x.want ≤ width d.p)) = true from h)).1
        have tail := ih (install T x.addr r) (b - cost x)
          (k ((answer T x.addr r).take x.want)) (clean.2 _)
        simp only [play, h, ↓reduceIte, List.mem_cons, List.map_cons, List.sum_cons, Nat.add_mul]
        constructor
        · intro q hq
          rcases hq with hq | hq
          · subst q
            exact ⟨clean.1, (domainLaw d.p x.addr clean.1).2.2⟩
          · exact tail.1 q hq
        · exact (Nat.add_le_add (blocksFit d.p x) tail.2).trans_eq (Nat.add_sub_of_le hc)
      · simp [play, h]

/-- Along the path taken by the lazy table compare only prefixes actually
returned. No condition is imposed after a rejected or exhausted call. -/
def Agrees (d : Config) (E : Environment) (T : Table) (b : Nat)
    (rows : List Bytes) (a : Plan) : Prop :=
  match rows, a with
  | r :: rs, .ask x k =>
    let y := (answer T x.addr r).take x.want
    legal d b x = true →
      (Quant.row E d x.addr).take x.want = y ∧
      Agrees d E (install T x.addr r) (b - cost x) rs (k y)
  | _, _ => True
termination_by rows.length

/-- Pathwise agreement preserves the full adaptive view, including a
decision made at a stopping node, budget rejection or row exhaustion. -/
theorem sameView :
    ∀ (d : Config) (E : Environment) (T : Table) (b : Nat) (rows : List Bytes) (a : Plan),
      Agrees d E T b rows a →
      play d (Quant.fixed E d) b (List.replicate rows.length []) a = play d T b rows a := by
  intro d E T b rows a
  induction rows generalizing T b a with
  | nil => cases a <;> simp [play]
  | cons r rs ih =>
    cases a with
    | stop v => simp [play]
    | ask x k =>
      intro H
      by_cases h : legal d b x = true
      · rw [Agrees] at H
        have step := H h
        have stable := Quant.interfaces.2.2.1 E d x.addr []
        have tail := ih (install T x.addr r) (b - cost x)
          (k ((answer T x.addr r).take x.want)) step.2
        simp only [List.length_cons, List.replicate_succ, play, h, ↓reduceIte]
        rw [stable.1, stable.2, step.1, tail]
      · simp [List.replicate_succ, play, h]

end
end QRCS.ScbSecurity
