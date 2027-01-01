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

import ScbIntegration

/-!
QSA-LEAN-14. A complete SCB transcript carries its own domain delimiter.
The final high bit may occupy either the delimiter byte or a separate
byte. Both encodings identify the same domain before any sponge call.
-/

set_option autoImplicit false
namespace QRCS.ScbSecurity
open QRCS.SCB QRCS.SCB.Ideal QRCS.SCB.Model
noncomputable section

/-- The three delimited suffixes used by the SCB byte interfaces. -/
def suffixFor : Domain → Octet
  | .named => 0x04
  | .digest => 0x06
  | .shake => 0x1f

/-- Complete final padding at the selected rate and declared domain.
The profile fixes the rate. The requested output length is separate. -/
def Canonical (p : Profile) (a : Address) : Prop :=
  ∃ x : Bytes, a.input = finish (rate p) (suffixFor a.domain) x

private theorem low (d : Domain) : (suffixFor d).val < 128 := by
  cases d <;> decide

/-- Keep the last recognized delimiter, including its single-byte form.
The decoder is used only on canonical transcripts. -/
private def mark (old : Domain) (b : Octet) : Domain :=
  if b = 0x04 ∨ b = 0x84 then .named
  else if b = 0x06 ∨ b = 0x86 then .digest
  else if b = 0x1f ∨ b = 0x9f then .shake
  else old

private theorem ordinary (old d : Domain) : mark old (suffixFor d) = d := by
  cases d <;> rfl

private theorem packed (old d : Domain) : mark old (suffixFor d + 128) = d := by
  cases d <;> rfl

private theorem zeros (old : Domain) (n : Nat) :
    (List.replicate n (0 : Octet)).foldl mark old = old := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [List.replicate_succ, List.foldl_cons]
    exact ih

private theorem readDomain (p : Profile) (d : Domain) (x : Bytes) :
    (finish (rate p) (suffixFor d) x).foldl mark .named = d := by
  have trailer := (finish_spec (rate p) (sizes p).1 (suffixFor d) (low d) x).2.2
  rw [trailer, List.foldl_append]
  by_cases h : x.length % rate p + 1 = rate p
  · rw [ite_eq_left h]
    exact packed (x.foldl mark .named) d
  · rw [ite_eq_right h, List.foldl_append, List.foldl_append, zeros]
    exact ordinary (x.foldl mark .named) d

/-- At either profile a canonical input is a positive whole number of
rate blocks. Its bytes determine the entire typed address uniquely. -/
theorem domainLaw :
    ∀ (p : Profile) (a : Address), Canonical p a →
      0 < a.input.length ∧ a.input.length % rate p = 0 ∧
      (∀ b : Address, Canonical p b → a.input = b.input → a = b) := by
  rintro p ⟨d, x⟩ ⟨u, hu⟩
  change x = finish (rate p) (suffixFor d) u at hu
  have pad := finish_spec (rate p) (sizes p).1 (suffixFor d) (low d) u
  refine ⟨?_, ?_, ?_⟩
  · change 0 < x.length
    rw [hu, pad.1]
    exact Nat.mul_pos (Nat.succ_pos _) (sizes p).1
  · change x.length % rate p = 0
    rw [hu]
    exact pad.2.1
  · rintro ⟨e, y⟩ ⟨v, hv⟩ eq
    change y = finish (rate p) (suffixFor e) v at hv
    change x = y at eq
    have same : d = e := by
      rw [← readDomain p d u, ← readDomain p e v, ← hu, ← hv, eq]
    rw [same, eq]

/-- All internal calls meet the canonical-input condition. The aligned
name and customization prefix adds no second finalization to the seed. -/
theorem internalDomains :
    ∀ (d : Config) (seed key buf stream : Bytes),
      Canonical d.p (startAddr d seed) ∧
      Canonical d.p (streamAddr d key) ∧
      Canonical d.p (digestAddr d key buf stream) := by
  intro d seed key buf stream
  refine ⟨⟨align (rate d.p) (headerBytes (rate d.p) d.info) ++ seed, ?_⟩,
    ⟨key, rfl⟩, ⟨hashPrefix d.mem key buf (blocks d stream) (lineCount d.mem), rfl⟩⟩
  exact (finish_align (rate d.p) (sizes d.p).1 0x04 (headerBytes (rate d.p) d.info) seed).symm

end
end QRCS.ScbSecurity
