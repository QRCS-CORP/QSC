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

import CsxSlices
import CsxAuditPath

/-!
QSA-LEAN-16. A primitive test keeps its local simulation fixed while
the primitive under test changes. Use one draw throughout each test,
never an independently sampled transition for each queried input.
-/

set_option autoImplicit false
set_option exponentiation.threshold 2048
set_option maxHeartbeats 1400000
namespace QRCS.CsxSecurity
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
open QRCS.Integration QRCS.Keccak QRCS.SP800185
open QRCS.CSX
open QRCS.KeccakSecurity (asOracle)
noncomputable section

abbrev Draw := QRCS.KeccakSecurity.Ideal
abbrev KeyTest (p : Profile) := Keys p → Prop
abbrev TagService (p : Profile) (I : Type) := Family → MacKey p → I → Tag p

def fixedFamily : Family := QRCS.Integration.Csx.concrete

/-- A sampled expansion has one independent master and one permutation. -/
def sampledKey (p : Profile) (d : Domain) (test : KeyTest p) : ℚ :=
  prob (fun z : Draw × Master p =>
    test (selectKeys p (material (asOracle z.1) p d z.2)))

/-- Same key and same draw at every fresh address or history node. -/
def sampledTag {p : Profile} {I : Type} (service : TagService p I)
    (z : Draw × MacKey p) : I → Tag p :=
  service (family (asOracle z.1)) z.2

/-- The two product spaces have nonzero mass. The sampled joint test
has the same value whether it uses the full response or the key API. -/
theorem sampleLaw :
    ∀ (p : Profile) (d : Domain) (test : KeyTest p),
      0 < Nat.card (Draw × Master p) ∧ 0 < Nat.card (Draw × MacKey p) ∧
      sampledKey p d test =
        prob (fun z : Draw × Master p => test (joint p (family (asOracle z.1)) d z.2)) := by
  intro p d test
  let : Finite Draw := Finite.of_injective (fun π : Draw => fun x => π x) (by
    intro π σ h
    exact Equiv.ext (fun x => congrFun h x))
  let : Nonempty Draw := ⟨Equiv.refl QRCS.SCB.Lanes⟩
  refine ⟨Nat.card_pos, Nat.card_pos, ?_⟩
  unfold sampledKey
  apply congrArg prob
  funext z
  rw [(materialLaw (asOracle z.1) p d z.2).1]

/-- Two estimates on the same test of joint key material. The second
comparison is to a whole uniform byte string before splitting the keys. -/
structure DerivationEstimate (p : Profile) (d : Domain) (eligible : KeyTest p → Prop)
    (η δ : ℚ) : Prop where
  nonnegative : 0 ≤ η ∧ 0 ≤ δ
  fixedStep : ∀ test, eligible test →
    |prob (fun m : Master p => test (joint p fixedFamily d m)) - sampledKey p d test| ≤ η
  idealStep : ∀ test, eligible test →
    |sampledKey p d test - prob (fun x : Output => test (selectKeys p x))| ≤ δ

/-- Derive the earlier joint-key premise with no additional charge for
the eight skipped bytes after the cipher key or for separating the keys. -/
theorem derivationLaw :
    ∀ (p : Profile) (d : Domain) (eligible : KeyTest p → Prop) (η δ : ℚ),
      DerivationEstimate p d eligible η δ →
      ∀ test, eligible test → kdfGap p fixedFamily d test ≤ η + δ := by
  intro p d eligible η δ h test ok
  have side := h.idealStep test ok
  rw [uniformLaw] at side
  unfold kdfGap
  exact (abs_sub_le _ (sampledKey p d test) _).trans (add_le_add (h.fixedStep test ok) side)

/-- Bound only the selected tag primitive. A comparison with the ideal
table must preserve the complete marginal laws and control path mismatch. -/
structure TagEstimate {p : Profile} {I : Type} (service : TagService p I)
    (size : I → Nat) (w : Fuel) (eligible : Audit I (Tag p) → Prop) (η δ : ℚ) : Prop where
  nonnegative : 0 ≤ η ∧ 0 ≤ δ
  fixedStep : ∀ a, eligible a → Metered size w.issues w.checks w.bytes a →
    |prob (fun k : MacKey p => hit (service fixedFamily k) [] a) -
      prob (fun z : Draw × MacKey p => hit (sampledTag (p := p) service z) [] a)| ≤ η
  paired : ∀ a, eligible a → Metered size w.issues w.checks w.bytes a →
    ∃ c : Coupling (sampledTag (p := p) service), mismatch c a ≤ δ

/-- One pathwise comparison works with both address spaces. It leaves
the fresh and retained numerical premises distinct. -/
theorem tagLaw :
    ∀ (p : Profile) {I : Type} (service : TagService p I) (size : I → Nat)
      (w : Fuel) (eligible : Audit I (Tag p) → Prop) (η δ : ℚ),
      TagEstimate (p := p) service size w eligible η δ →
      ∀ a, eligible a → Metered size w.issues w.checks w.bytes a →
        |prob (fun k : MacKey p => hit (service fixedFamily k) [] a) -
          prob (fun G : I → Tag p => hit G [] a)| ≤ η + δ := by
  intro p I service size w eligible η δ h a ok cap
  obtain ⟨c, hc⟩ := h.paired a ok cap
  have right := (couplingLaw (sampledTag (p := p) service) c a []).trans hc
  exact (abs_sub_le _ (prob (fun z : Draw × MacKey p => hit (sampledTag (p := p) service z) [] a)) _).trans
    (add_le_add (h.fixedStep a ok cap) right)

/-- CSX uses the post-feed-forward keystream with a 128-bit counter.
Preserve the profile-specific comparison to a consistent random function. -/
structure StreamEstimate (p : Profile) (w : Fuel) (eligible : Bool → Script → Prop)
    (S : ℚ) : Prop where
  nonnegative : 0 ≤ S
  bound : w.blocks ≤ 2^128 → ∀ bit a, eligible bit a → Distinct w.blocks [] a →
    streamGap p bit a ≤ S

end
end QRCS.CsxSecurity
