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

import CtrSchedule

/-! CSX-03. Boundary cases and a nonempty matching schedule for both profiles. -/
set_option autoImplicit false
namespace QRCS.CSX.Counter

/-- Four nonempty calls with no AAD and one checkpoint. The KMAC entry positions
    count earlier nonce and ciphertext bytes modulo 72. -/
def sample : List Chunk :=
  [⟨[42], false, 0⟩, ⟨List.replicate 127 7, false, 17⟩,
   ⟨List.replicate 128 8, false, 16⟩, ⟨List.replicate 129 9, true, 16⟩]

def initial : Cursor := ⟨2^64 - 1, 0⟩

theorem sample_ok (h : Host) :
    Admitted h initial sample ∧ consumed sample = 5 ∧ payload sample = 385 ∧
    ticks (split128 initial.nonce) 5 = ⟨4, 1⟩ := by
  have len : consumed sample = 5 ∧ payload sample = 385 := by
    simp [consumed, payload, sample, charge]
  refine ⟨?_, len.1, len.2, ?_⟩
  have cap : 193 ≤ sizeMax h := by cases h <;> decide
  · simp only [sample, initial, Admitted, Permitted, advance, request, space, charge,
    List.length_replicate, List.length_cons, List.length_nil, Bool.false_eq_true, ↓reduceIte]
    simp
    omega
  · rw [ticks_exact _ _ (by unfold initial; decide)]
    rfl

theorem sample_run (p : Pinned.Profile) (s : Pinned.Octets) (h g : Host) :
    ∃ out : List Chunk, out.map request = sample.map request ∧
      execute h (pad p s) initial sample =
        some ⟨out, List.range' (2^64-1) 5, ⟨2^64+4, 385⟩⟩ ∧
      execute g (pad p s) initial out =
        some ⟨sample, List.range' (2^64-1) 5, ⟨2^64+4, 385⟩⟩ := by
  have run := peer_recovery p s h g initial sample (by decide) (sample_ok h).1 (sample_ok g).1
  rw [(sample_ok h).2.1, (sample_ok h).2.2.1] at run
  exact run

theorem limits (h : Host) :
    check h ⟨0, 0⟩ ⟨0, true, 0⟩ = false ∧
    check h ⟨0, 0⟩ ⟨0, false, 0⟩ = false ∧
    check h ⟨2^128 - 1, 0⟩ ⟨1, false, 0⟩ = false ∧
    check h ⟨2^128 - 2, 0⟩ ⟨128, true, 71⟩ = true ∧
    check h ⟨2^128 - 2, 0⟩ ⟨129, false, 0⟩ = false ∧
    check h ⟨0, 2^64 - 3⟩ ⟨1, true, 71⟩ = true ∧
    check h ⟨0, 2^64 - 2⟩ ⟨1, false, 0⟩ = false ∧
    check h ⟨0, 2^64 - 1⟩ ⟨1, false, 0⟩ = false ∧
    check h ⟨0, 0⟩ ⟨1, true, 72⟩ = false ∧
    check h ⟨0, 0⟩ ⟨sizeMax h - 64, true, 0⟩ = true ∧
    check h ⟨0, 0⟩ ⟨sizeMax h - 63, true, 0⟩ = false ∧
    check h ⟨0, 0⟩ ⟨sizeMax h - 63, false, 0⟩ = true := by
  cases h <;> decide

theorem charge_examples :
    [0, 1, 127, 128, 129].map charge = [0, 1, 1, 1, 2] ∧
    charge 1 + charge 1 = 2 ∧ charge 2 = 1 ∧
    charge 1 + charge 127 = 2 ∧ charge 128 = 1 := by decide

end QRCS.CSX.Counter
