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

import CtrHistory

/-! RCS-03. Inhabited schedules, carry and guard boundaries for every profile. -/

set_option autoImplicit false
namespace QRCS.RCS.Counter
open QRCS.RCS.Model QRCS.RCS.Derivation

/-- Five calls with no AAD and one final checkpoint. The entry positions
are the earlier nonce and ciphertext byte totals reduced modulo the rate. -/
def sample (p : Profile) : List Chunk :=
  [⟨[], false, 0⟩, ⟨[0], false, 32⟩, ⟨List.replicate 31 0, false, 65⟩,
   ⟨List.replicate 32 0, false, 128 % rate p⟩,
   ⟨List.replicate 33 0, true, 192 % rate p⟩]

/-- The first nonempty call crosses the low limb boundary. -/
theorem sample_ok (h : Host) (p : Profile) (vec : Bool) :
    Admitted (initialized h p vec) ⟨2^64 - 1, 0⟩ (sample p) ∧
    consumed (sample p) = 5 ∧ payload (sample p) = 97 := by
  have hp := (initialized_ok h p vec).2
  have bound : 1000 ≤ sizeMax h := by cases h <;> decide
  have tag : tagBytes p ≤ 64 := by cases p <;> decide
  have ratePos : 65 < rate p := by cases p <;> decide
  have a := Nat.mod_lt 128 (show 0 < rate p from by omega)
  have b := Nat.mod_lt 192 (show 0 < rate p from by omega)
  refine ⟨?_, by cases p <;> decide, by cases p <;> decide⟩
  have he : (initialized h p vec).fields = expected p (initialized h p vec).vector := rfl
  have hh : (initialized h p vec).host = h := rfl
  simp only [sample, Admitted, Permitted, hp, he, hh, advance, request, space, charge,
    List.length_replicate, List.length_cons, List.length_nil, Bool.false_eq_true, ↓reduceIte]
  simp
  omega

theorem limits (h : Host) (p : Profile) (vec : Bool) :
    check (initialized h p vec) ⟨2^256 - 1, 2^64 - 42⟩ ⟨0, true, 0⟩ = true ∧
    check (initialized h p vec) ⟨2^256 - 1, 0⟩ ⟨1, false, 0⟩ = false ∧
    check (initialized h p vec) ⟨2^256 - 2, 0⟩ ⟨32, true, 0⟩ = true ∧
    check (initialized h p vec) ⟨2^256 - 2, 0⟩ ⟨33, false, 0⟩ = false ∧
    check (initialized h p vec) ⟨0, 2^64 - 42⟩ ⟨1, false, 0⟩ = false ∧
    check (initialized h p vec) ⟨0, 0⟩ ⟨0, false, rate p⟩ = false ∧
    space p ⟨sizeMax h - tagBytes p, true, 0⟩ = sizeMax h ∧
    sizeMax h < space p ⟨sizeMax h - tagBytes p + 1, true, 0⟩ ∧
    space p ⟨sizeMax h, false, 0⟩ = sizeMax h := by
  have hs := (initialized_ok h p vec).1
  have hp := (initialized_ok h p vec).2
  have ratePos : 0 < rate p := (profile_bounds p).1
  have large : 1000 ≤ sizeMax h := by cases h <;> decide
  have tag : tagBytes p ≤ 64 := by cases p <;> decide
  refine ⟨(empty_iff _ _ _ _ (by decide)).mpr ⟨hs, (by rw [hp]; exact ratePos), Nat.le_refl _⟩,
    (rejection_iff _ _ _ (by decide)).mpr (.inr (.inr (.inr (.inr (by decide))))),
    (check_iff _ _ _ (by decide)).mpr ?_,
    (rejection_iff _ _ _ (by decide)).mpr (.inr (.inr (.inr (.inr (by decide))))),
    (rejection_iff _ _ _ (by decide)).mpr (.inr (.inr (.inl (by decide)))),
    (rejection_iff _ _ _ (by decide)).mpr (.inr (.inl (by rw [hp]; exact Nat.le_refl _))),
    ?_, ?_, rfl⟩
  · rw [Permitted, ← state_iff, hp]
    exact ⟨hs, ratePos, by decide, by simp [space, initialized]; omega, by decide⟩
  · simp [space]
    omega
  · simp [space]
    omega

end QRCS.RCS.Counter
