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

import SpKmac

/-!
QSA-LEAN-12. Relate the final rate block of the record MAC to the
byte-wise finalization used by the shared KMAC model.
-/

set_option autoImplicit false
namespace QRCS.Integration
open QRCS.SCB QRCS.Keccak

/-- The final bit shares the delimiter byte exactly when one position remains. -/
theorem pad_eq (r : Nat) (xs : Bytes) (h : xs.length < r) :
    finish r 0x04 xs =
      (if xs.length + 1 = r then xs ++ [0x84]
       else xs ++ [0x04] ++ List.replicate (r - xs.length - 2) 0 ++ [0x80]) := by
  have last : (0x04 : Octet) + 128 = 0x84 := by decide
  rw [(finish_spec r (by omega) 0x04 (by decide) xs).2.2, Nat.mod_eq_of_lt h, last]
  by_cases hp : xs.length + 1 = r
  · simp only [ite_eq_left hp]
  · simp only [ite_eq_right hp, List.append_assoc]

/-- Completing a single block absorbs its bytes exactly once, on the last update. -/
theorem feed_to_full (K : QRCS.SCB.Keccak) (r : Nat) (s : Sponge) (xs : Bytes)
    (hs : s.pending.length < r) (h : (s.pending ++ xs).length = r) :
    feed K r s xs =
      ⟨K 24 (fun i => xorByte (s.lanes i) ((s.pending ++ xs).getD i.val 0)), []⟩ := by
  induction xs generalizing s with
  | nil =>
    rw [List.append_nil] at h
    omega
  | cons b bs ih =>
    change feed K r (absorbByte K r s b) bs = _
    cases bs with
    | nil =>
      change absorbByte K r s b = _
      simp only [absorbByte, ite_eq_left h]
    | cons c cs =>
      have lt : (s.pending ++ [b]).length < r := by
        simp only [List.length_append, List.length_cons, List.length_nil] at h ⊢
        omega
      have step : absorbByte K r s b = ⟨s.lanes, s.pending ++ [b]⟩ := by
        simp only [absorbByte, ite_eq_right (Nat.ne_of_lt lt)]
      have eq : s.pending ++ (b :: c :: cs) = (s.pending ++ [b]) ++ (c :: cs) :=
        (List.append_assoc s.pending [b] (c :: cs)).symm
      rw [step, eq]
      rw [eq] at h
      exact ih ⟨s.lanes, s.pending ++ [b]⟩ lt h

/-- From a valid position after the trailer, finalization performs one
24-round transformation of the zero-extended padded rate block XORed
with the current state, then leaves an empty pending buffer. -/
theorem finalize_block (K : QRCS.SCB.Keccak) (r : Nat) (s : Sponge)
    (hs : s.pending.length < r) :
    finalizeBytes K r 0x04 s =
      ⟨K 24 (fun i => xorByte (s.lanes i) ((finish r 0x04 s.pending).getD i.val 0)), []⟩ := by
  have hp := finish_spec r (by omega) 0x04 (by decide) s.pending
  have full := hp.1
  rw [Nat.div_eq_of_lt hs, Nat.zero_add, Nat.one_mul] at full
  obtain ⟨xs, hx⟩ : ∃ xs : Bytes, finish r 0x04 s.pending = s.pending ++ xs := ⟨_, hp.2.2⟩
  rw [finalizeBytes, hx, List.drop_left]
  rw [hx] at full
  exact feed_to_full K r s xs hs full

end QRCS.Integration
