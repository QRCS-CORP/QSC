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

import SeedWords
import SeedCount

/-! SCB-05. Finite sampling of concatenated strings and fixed-width tapes. -/

set_option autoImplicit false
namespace QRCS.SCB.Ideal

/-- Independent uniform pieces enumerate exactly the uniform concatenation. -/
theorem words_join (w n : Nat) :
    (words w).flatMap (fun a => (words n).map (fun b => a ++ b)) = words (w+n) := by
  induction w with
  | zero => simp [words]
  | succ w ih =>
    rw [Nat.succ_add, words, words, List.flatMap_assoc]
    apply congrArg (List.flatMap · (List.finRange 256))
    funext a
    rw [List.flatMap_map, ← ih, List.map_flatMap]
    simp only [List.map_map, Function.comp_def, List.cons_append]

/-- Every entry drawn from the width-w pool consists of exactly w bytes. -/
theorem draw_width (w k : Nat) (xs : List Bytes) (h : xs ∈ draws (words w) k) :
    ∀ x ∈ xs, x.length = w := by
  induction k generalizing xs with
  | zero =>
    rw [draws, List.mem_singleton] at h
    simp [h]
  | succ k ih =>
    rw [draws, List.mem_flatMap] at h
    obtain ⟨tail, ht, hx⟩ := h
    obtain ⟨head, hh, rfl⟩ := List.mem_map.mp hx
    exact List.forall_mem_cons.mpr ⟨(mem_words head w).mp hh, ih tail ht⟩

end QRCS.SCB.Ideal
