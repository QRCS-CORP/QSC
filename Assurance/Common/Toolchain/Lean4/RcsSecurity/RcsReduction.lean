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

import RcsComparison
import RcsFreshQuant
import RcsHistoryQuant

/-!
QSA-LEAN-15. Feed the shared-function estimates into the existing
RCS-05 and RCS-06 reductions at their original resource prices.
The fresh authenticated-encryption calculation uses two joint tests.
-/

set_option autoImplicit false
set_option exponentiation.threshold 2048
set_option maxHeartbeats 1400000
namespace QRCS.RcsSecurity
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
open QRCS.Integration QRCS.Keccak QRCS.SP800185
open QRCS.RCS
open QRCS.Quantitative (ceiling)
noncomputable section

/-- One set of estimates for one profile and its resource class. -/
structure Allowances where
  etaD : ℚ
  deltaD : ℚ
  etaF : ℚ
  deltaF : ℚ
  etaO : ℚ
  deltaO : ℚ
  P : ℚ

def D (b : Allowances) := b.etaD + b.deltaD
def F (b : Allowances) := b.etaF + b.deltaF
def O (b : Allowances) := b.etaO + b.deltaO

/-- Only the profile selected by the enclosing theorem is evaluated. -/
def accounts (b : Allowances) : Quant.Estimates
  | .derive _ => D b
  | .core _ => b.P
  | .tag _ .fresh => F b
  | .tag _ .online => O b
  | _ => 0

def freshService (p : Profile) (L : Nat) : TagService p (Addr L) :=
  fun e key i => tagOracle p e key i

def retainedService (p : Profile) (L : Nat) : TagService p (Online.Node L) :=
  fun e key i => Online.chainTag p e key i

/-- Keep the actual eligibility projections and the original schedule,
byte, issuance and verification constraints of the fresh reduction. -/
structure FreshInputs (p : Profile) (d : Domain) (w : Fuel) (r : Price)
    (c : Class p w) (b : Allowances) : Prop where
  keys : DerivationEstimate p d (c.kdf (timeLimit r w)) b.etaD b.deltaD
  core : CoreEstimate p w (c.block (timeLimit r w)) b.P
  tags : TagEstimate (p := p) (freshService p w.bytes) (fun i => (raw i).length) w
    (fun a => c.mac (timeLimit r w) a ∧ AuditBudget (p := p) w.issues w.checks w.bytes a)
    b.etaF b.deltaF

/-- Keep all checkpoint authorization and prefix restrictions. -/
structure RetainedInputs (p : Profile) (d : Online.Rules) (w : Fuel) (r : Price)
    (c : Online.Tests p w) (b : Allowances) : Prop where
  keys : DerivationEstimate p (Online.context d) (c.kdf (timeLimit r w)) b.etaD b.deltaD
  core : CoreEstimate p w (c.block (timeLimit r w)) b.P
  tags : TagEstimate (p := p) (retainedService p w.bytes) (fun i => Online.mass i.val) w
    (fun a => c.online (timeLimit r w) a ∧
      Online.Budget (p := p) d w.issues w.checks w.bytes [] a) b.etaO b.deltaO

/-- Recover both registered primitive interfaces without assuming either
construction-level security conclusion. -/
theorem interfaces :
    ∀ (p : Profile) (w : Fuel) (r : Price) (b : Allowances),
      (∀ (d : Domain) (c : Class p w), FreshInputs p d w r c b →
        Premises p fixedFamily d w r c (Quant.oneShot p (accounts b))) ∧
      (∀ (d : Online.Rules) (c : Online.Tests p w), RetainedInputs p d w r c b →
        Online.Hypotheses p fixedFamily d w r c (Quant.histories p (accounts b))) := by
  intro p w r b
  constructor
  · intro d c h
    have hd := h.keys.nonnegative
    have hf := h.tags.nonnegative
    refine ⟨⟨add_nonneg hd.1 hd.2, h.core.nonnegative, add_nonneg hf.1 hf.2⟩,
      derivationLaw p d _ _ _ h.keys, h.core.bound, ?_⟩
    intro a ok cap
    exact tagLaw p (freshService p w.bytes) _ w _ _ _ h.tags a ⟨ok, cap⟩
      (freshMeter p w.bytes w.issues w.checks w.bytes a cap)
  · intro d c h
    have hd := h.keys.nonnegative
    have ho := h.tags.nonnegative
    refine ⟨⟨add_nonneg hd.1 hd.2, h.core.nonnegative, add_nonneg ho.1 ho.2⟩,
      derivationLaw p (Online.context d) _ _ _ h.keys, h.core.bound, ?_⟩
    intro a ok cap
    exact tagLaw p (retainedService p w.bytes) _ w _ _ _ h.tags a ⟨ok, cap⟩
      (retainedMeter p w.bytes d w.issues w.checks w.bytes [] a cap)

/-- Fresh privacy, first acceptance and privacy with permitted decryptions.
The joint-key replacement occurs separately for hiding and for integrity. -/
theorem freshBound :
    ∀ {C : Type} [Finite C] [Nonempty C] (p : Profile) (d : Domain) (w : Fuel)
      (r : Price) (c : Class p w) (b : Allowances) (A : C → Plan p),
      DomainOK p d w → (∀ x, Safe p d w [] (A x)) →
      (∀ x, Covered p fixedFamily w r c (A x)) → FreshInputs p d w r c b →
      (∀ x, Affordable r (Quant.paid r w - r.setup) (A x)) ∧
      advantage p fixedFamily d w A false ≤
        min (1/2) (D b + b.P + Quant.switchTerm w.blocks) ∧
      (∀ side, integrity p fixedFamily d w A side ≤
        min 1 (D b + F b + Quant.guessTerm (Quant.bits p) w.checks)) ∧
      advantage p fixedFamily d w A true ≤
        min (1/2) (2 * D b + b.P + F b + Quant.switchTerm w.blocks +
          Quant.guessTerm (Quant.bits p) w.checks) := by
  intro C _ _ p d w r c b A valid safe cover hyp
  have h := Quant.fresh p fixedFamily d w r c (accounts b) A valid safe cover
    ((interfaces p w r b).1 d c hyp)
  refine ⟨h.1, ?_, ?_, ?_⟩
  · have u := h.2.1
    rw [ceiling, Quant.u_eq] at u
    exact u
  · intro side
    have j := h.2.2.1 side
    rw [ceiling, Quant.j_eq] at j
    exact j
  · have a := h.2.2.2.1
    have eq : Quant.primitiveAE p (accounts b) = 2 * D b + b.P + F b := by
      change (D b + b.P) + (D b + F b) = _
      ring
    rw [ceiling, Quant.sum_eq, eq] at a
    exact a

/-- Retained privacy is restricted to the rejecting path. The first
fresh acceptance bound uses a separate estimate for complete histories. -/
theorem retainedBound :
    ∀ {C : Type} [Finite C] [Nonempty C] (p : Profile) (d : Online.Rules) (w : Fuel)
      (r : Price) (c : Online.Tests p w) (b : Allowances) (A : C → Online.Tree p),
      Online.Parameters p d w → (∀ x, Online.Admitted p d w Online.initial (A x)) →
      (∀ x, Online.Covers p fixedFamily w r c (A x)) → RetainedInputs p d w r c b →
      (∀ x, Online.Pays r (Quant.paid r w - r.setup) (A x)) ∧
      Online.privacy p fixedFamily d w A ≤
        min (1/2) (D b + b.P + Quant.switchTerm w.blocks) ∧
      (∀ side, Online.forgery p fixedFamily d w A side ≤
        min 1 (D b + O b + Quant.guessTerm (Quant.bits p) w.checks)) := by
  intro C _ _ p d w r c b A valid safe cover hyp
  have h := Quant.retained p fixedFamily d w r c (accounts b) A valid safe cover
    ((interfaces p w r b).2 d c hyp)
  refine ⟨h.1, ?_, ?_⟩
  · have u := h.2.1
    rw [ceiling, Quant.u_eq] at u
    exact u
  · intro side
    have j := h.2.2.1 side
    rw [ceiling, Quant.j_eq] at j
    exact j

end
end QRCS.RcsSecurity
