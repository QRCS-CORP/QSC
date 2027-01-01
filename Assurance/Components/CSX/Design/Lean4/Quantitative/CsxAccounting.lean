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

import CsxProjection
import CsxThresholds

/-! QSA-LEAN-09. A schedule of primitive bounds applies at one fixed profile,
environment and budget. The projections retain the game's actual test types. -/
set_option autoImplicit false
set_option exponentiation.threshold 2048
namespace QRCS.CSX.Quant
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
open QRCS.Quantitative (Cipher Environment Factor Prices Usage work Metric Mode
  total ceiling)
noncomputable section

abbrev Estimates := Factor → ℚ

def jointGap (p : Profile) (b : Estimates) := b (.derive (cipher p))
def streamLoss (p : Profile) (b : Estimates) := b (.core (cipher p))
def tagGap (p : Profile) (b : Estimates) (m : Mode) := b (.tag (cipher p) m)

def oneShot (p : Profile) (b : Estimates) : Gaps :=
  ⟨jointGap p b, streamLoss p b, tagGap p b .fresh⟩

def histories (p : Profile) (b : Estimates) : Online.Loss :=
  ⟨jointGap p b, streamLoss p b, tagGap p b .online⟩

def primitiveAE (p : Profile) (b : Estimates) :=
  (jointGap p b + streamLoss p b) + (jointGap p b + tagGap p b .fresh)

theorem zeroSwitch (p : Profile) (n : ℕ) :
    QRCS.Quantitative.switching (cipher p) n = 0 := by
  cases p <;> rfl

theorem u_eq (p : Profile) (w : Fuel) (b : Estimates) :
    total (usage w) b (.privacy (cipher p)) = jointGap p b + streamLoss p b := by
  rw [QRCS.Quantitative.quantitative.2.2.2.2.2.2.2.2, zeroSwitch, add_zero]
  rfl

theorem j_eq (p : Profile) (w : Fuel) (b : Estimates) (m : Mode) :
    total (usage w) b (.auth (cipher p) m) =
      jointGap p b + tagGap p b m + guessTerm w.checks := by
  rw [QRCS.Quantitative.quantitative.2.2.2.2.2.2.2.1, (projection.1 p).2.1]
  rfl

theorem sum_eq (p : Profile) (w : Fuel) (b : Estimates) :
    total (usage w) b (.ae (cipher p)) = primitiveAE p b + guessTerm w.checks := by
  rw [QRCS.Quantitative.quantitative.2.2.2.2.1, u_eq, j_eq, primitiveAE, add_assoc (jointGap p b + streamLoss p b)]

theorem accounting :
    (∀ (p : Profile) (w : Fuel) (b : Estimates),
      total (usage w) b (.privacy (cipher p)) = privacyCost w (oneShot p b) ∧
      total (usage w) b (.privacy (cipher p)) = Online.privacyLoss w (histories p b) ∧
      total (usage w) b (.auth (cipher p) .fresh) = integrityCost p w (oneShot p b) ∧
      total (usage w) b (.auth (cipher p) .online) = Online.authLoss p w (histories p b) ∧
      total (usage w) b (.ae (cipher p)) = privacyCost w (oneShot p b) +
        integrityCost p w (oneShot p b) ∧
      total (usage w) b (.ae (cipher p)) =
        primitiveAE p b + guessTerm w.checks) ∧
    (∀ (p : Profile) (b c : Estimates),
      jointGap p b = jointGap p c → streamLoss p b = streamLoss p c →
      tagGap p b .fresh = tagGap p c .fresh → oneShot p b = oneShot p c) ∧
    (∀ (p : Profile) (b c : Estimates),
      jointGap p b = jointGap p c → streamLoss p b = streamLoss p c →
      tagGap p b .online = tagGap p c .online → histories p b = histories p c) ∧
    (∀ (p : Profile) (n : ℕ), QRCS.Quantitative.switching (cipher p) n = 0) ∧
    Factor.core (cipher .csx20) ≠ Factor.core (cipher .csx40) := by
  refine ⟨?_, ?_, ?_, zeroSwitch, by decide⟩
  · intro p w b
    have h := u_eq p w b
    have j := j_eq p w b .fresh
    refine ⟨h,h,j,j_eq p w b .online,?_,sum_eq p w b⟩
    rw [QRCS.Quantitative.quantitative.2.2.2.2.1, h, j]
    rfl
  · intro p b c hd hp hf
    rw [oneShot, oneShot, hd, hp, hf]
  · intro p b c hd hp ho
    rw [histories, histories, hd, hp, ho]

end
end QRCS.CSX.Quant
