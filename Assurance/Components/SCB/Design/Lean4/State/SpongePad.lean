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

import Octet

/-!
SCB-01. Separate zero alignment of the cSHAKE name and customization
from the final delimited suffix on the message.
-/

set_option autoImplicit false
namespace QRCS.SCB

/-- The custom preamble absorbs a partial rate block only when one remains. -/
def align (r : Nat) (x : Bytes) : Bytes :=
  if x.length % r = 0 then x else x ++ List.replicate (r - x.length % r) 0

/-- The final high bit shares the domain byte if just one position remains.
For the generic absorb helper, a domain already carrying that high bit
requires the final bit in a separate block. All SCB domains are below 128. -/
def finish (r : Nat) (domain : Octet) (x : Bytes) : Bytes :=
  x ++ (if x.length % r + 1 = r then
          if domain.val < 128 then [domain + 128]
          else [domain] ++ List.replicate (r - 1) 0 ++ [128]
        else [domain] ++ List.replicate (r - x.length % r - 2) 0 ++ [128])

/-- The first multiple strictly greater than the current byte length. -/
private theorem next_length (n r : Nat) (hr : 0 < r) :
    n + (r - n % r) = (n / r + 1) * r := by
  have h := Nat.mod_add_div n r
  have hlt := Nat.mod_lt n hr
  rw [Nat.mul_comm (n / r + 1), Nat.mul_add, Nat.mul_one]
  omega

/-- There are fewer than r added bytes, all zero, and no extra block. -/
theorem align_spec (r : Nat) (hr : 0 < r) (x : Bytes) :
    (align r x).length % r = 0 ∧
    x.length ≤ (align r x).length ∧
    (align r x).length < x.length + r ∧
    align r x = x ++ List.replicate ((align r x).length - x.length) 0 := by
  unfold align
  split
  · next h => simp [h, hr]
  · next h =>
    have hlt := Nat.mod_lt x.length hr
    simp only [List.length_append, List.length_replicate, Nat.add_sub_cancel_left]
    refine ⟨?_, by omega, by omega, True.intro⟩
    rw [next_length _ _ hr, Nat.mul_mod_left]

/-- For a low domain, finalization appends between one and r bytes.
The high bit in the one-byte case adds 128 without wrapping. -/
theorem finish_spec (r : Nat) (hr : 0 < r) (dom : Octet) (hd : dom.val < 128) (x : Bytes) :
    (finish r dom x).length = (x.length / r + 1) * r ∧
    (finish r dom x).length % r = 0 ∧
    finish r dom x = x ++ (if x.length % r + 1 = r then [dom + 128]
      else [dom] ++ List.replicate (r - x.length % r - 2) 0 ++ [128]) := by
  have hl : (finish r dom x).length = (x.length / r + 1) * r := by
    have hlt := Nat.mod_lt x.length hr
    rw [← next_length _ _ hr, finish, List.length_append]
    simp only [ite_eq_left hd]
    split <;> simp only [List.length_append, List.length_replicate, List.length_cons,
      List.length_nil] <;> omega
  refine ⟨hl, ?_, ?_⟩
  · rw [hl, Nat.mul_mod_left]
  · simp only [finish, ite_eq_left hd]

/-- An aligned preamble does not change the final message's padding. -/
theorem finish_align (r : Nat) (hr : 0 < r) (dom : Octet) (a b : Bytes) :
    finish r dom (align r a ++ b) = align r a ++ finish r dom b := by
  have h : (align r a ++ b).length % r = b.length % r := by
    rw [List.length_append, Nat.add_mod, (align_spec r hr a).1, Nat.zero_add, Nat.mod_mod]
  rw [finish, finish, h, List.append_assoc]

end QRCS.SCB
