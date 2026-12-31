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

import FreshGame

/-! RCS-05. A legal nonempty adaptive game and an illustrative choice of premise gaps. -/

set_option autoImplicit false
namespace QRCS.RCS.Fresh
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter
noncomputable section

/-- All three fresh contexts use one AAD byte and one payload byte. -/
def demoDomain : Domain := ⟨[], .w64, [1], fun _ => 1⟩

def demoHeader (n : ℕ) : Header := ⟨n, [[0xa5]]⟩

/-- Each frame costs 46 bytes. Each of four nodes charges one unit of
local work plus the interface step. Only the two issues spend blocks. -/
def demoFuel : Fuel := ⟨2, 1, 2, 138, 8⟩

/-- Use the second returned ciphertext and the first full tag for a
verification at a different nonce. The final guess reads the reply. -/
def demo (p : Profile) : Plan p :=
  .issue 1 (demoHeader 0) [1] [2] (fun _ t =>
    .issue 1 (demoHeader 1) [3] [4] (fun y _ =>
      .check 1 (demoHeader 2) y t (fun reply => .done 1 reply.isSome)))

private theorem demo_legal (p : Profile) (n : ℕ) (hn : n ≤ 2) :
    Legal p demoDomain (demoHeader n) 1 := by
  have ht : tagBytes p ≤ 64 := by cases p <;> decide
  simp [Legal, demoDomain, demoHeader, sizeMax, charge]
  omega

theorem demo_safe (p : Profile) :
    DomainOK p demoDomain demoFuel ∧ Safe p demoDomain demoFuel [] (demo p) := by
  constructor
  · have ht : 0 < tagBytes p := by cases p <;> decide
    simp [DomainOK, demoDomain, demoFuel, sizeMax, ht]
  · rw [demo, Safe]
    refine ⟨demo_legal p 0 (by decide), rfl, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · simp [unused]
    · decide
    · decide
    · decide
    · decide
    intro _ _ t
    rw [Safe]
    refine ⟨demo_legal p 1 (by decide), rfl, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · simp [unused, demoHeader, charge]
    · decide
    · decide
    · decide
    · decide
    intro y hy _
    rw [Safe]
    rw [show y.length = 1 from hy]
    refine ⟨demo_legal p 2 (by decide), ?_, ?_, ?_, fun reply => ?_⟩
    · decide
    · decide
    · decide
    · rw [Safe]
      decide

/-- The checked transcript differs from both issued transcripts for all
one-byte responses, regardless of the actual ciphertext values. -/
theorem demo_fresh (p : Profile) (x y : Bytes) (hx : x.length = 1) (hy : y.length = 1) :
    location demoFuel.bytes (demoHeader 2) y ∉
      [location demoFuel.bytes (demoHeader 1) y, location demoFuel.bytes (demoHeader 0) x] := by
  have distinct (n : ℕ) (hn : n < 2) (v : Bytes) (hv : v.length = 1) :
      location demoFuel.bytes (demoHeader 2) y ≠ location demoFuel.bytes (demoHeader n) v := by
    intro eq
    have h := identity_iff demoFuel.bytes p demoDomain (demoHeader 2) (demoHeader n) y v
      (by rw [hy]; exact demo_legal p _ (by decide))
      (by rw [hv]; exact demo_legal p _ (by omega))
      (by rw [hy]; decide) (by rw [hv]; change 46 ≤ 138; decide)
    have e : 2 = n := congrArg Header.nonce (h.mp eq).1
    omega
  simp [distinct 1 (by decide) y hy, distinct 0 (by decide) x hx]

set_option exponentiation.threshold 1024 in
/-- Hypothetical gaps only. This calculation assigns no concrete
distinguishing advantage to any primitive. -/
theorem informative (p : Profile) :
    (1/1000 : ℚ) + 1/1000 +
      ((demoFuel.blocks : ℚ) * ((demoFuel.blocks - 1 : ℕ) : ℚ) / 2^257) +
      (1/1000 + 1/1000 + (demoFuel.checks : ℚ) / 2^(8 * tagBytes p)) < 1/2 := by
  cases p <;> norm_num [demoFuel, tagBytes]

end
end QRCS.RCS.Fresh
