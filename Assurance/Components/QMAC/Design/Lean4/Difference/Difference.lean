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

import DifferencePoly
import UniformRoots
import StreamFinal

/-!
QMAC-04. Count field elements first. Transfer the same distribution to
the 32-byte input of the streaming recurrence through the QMAC-01 bijection.
-/

set_option autoImplicit false
open Polynomial
namespace QRCS.QMAC

/-- Uniform probability on the set of all 32-byte blocks, including zero. -/
noncomputable def uniformBlockProb (event : Block → Prop) : ℚ :=
  (Nat.card {h : Block // event h} : ℚ) / (Nat.card Block : ℚ)

/-- The field cardinality is also the exact number of possible input blocks. -/
theorem block_count : Nat.card Block = 2^256 :=
  (Nat.card_congr (Equiv.ofBijective encode block_bijection)).trans order_field

/-- Two evaluations use one common field input. The selected offset is fixed
outside the event. The transcript length includes the two final blocks. -/
theorem hash_difference (a b : Bytes) (z : AdjoinRoot modulus) (d : ℕ)
    (ha : a.length < 2^64) (hb : b.length < 2^64) (hne : a ≠ b)
    (da : a.length / 32 + 2 ≤ d) (db : b.length / 32 + 2 ≤ d) :
    offsetPoly a b z ≠ 0 ∧ (offsetPoly a b z).natDegree ≤ d ∧
    Nat.card {x : AdjoinRoot modulus //
      (messagePoly a).eval x + (messagePoly b).eval x = z} ≤ min (2^256) d ∧
    uniformProb (fun x => (messagePoly a).eval x + (messagePoly b).eval x = z)
      ≤ min 1 ((d : ℚ) / (2 : ℚ)^256) := by
  have ne := offset_ne a b z ha hb hne
  have deg := offset_degree a b z d (by rwa [frame_length]) (by rwa [frame_length])
  have event : (fun x => (messagePoly a).eval x + (messagePoly b).eval x = z) =
      (fun x => (offsetPoly a b z).IsRoot x) :=
    funext fun x => propext (offset_root a b z x).symm
  refine ⟨ne, deg, ?_⟩
  rw [event]
  exact uniform_roots _ ne d deg

/-- A common final mask cancels pointwise for arbitrary chunk boundaries. -/
theorem stream_xor (h f : Block) (cs ds : List Bytes) :
    encode (xorBlock (streamTag h f cs) (streamTag h f ds)) =
      (messagePoly cs.flatten).eval (encode h) + (messagePoly ds.flatten).eval (encode h) := by
  rw [encode_xor, stream_eval, stream_eval, add_add_add_comm, field_cancel, add_zero]

/-- The block event and the field event are in bijection, including the
normalizing sample spaces. There is no sampling or rounding error. -/
theorem stream_probability (cs ds : List Bytes) (f : Block) (z : AdjoinRoot modulus) :
    uniformBlockProb (fun h => encode (xorBlock (streamTag h f cs) (streamTag h f ds)) = z) =
      uniformProb (fun x => (messagePoly cs.flatten).eval x +
        (messagePoly ds.flatten).eval x = z) := by
  let e := Equiv.ofBijective encode block_bijection
  unfold uniformBlockProb uniformProb
  rw [Nat.card_congr e]
  have counts : Nat.card {h : Block //
      encode (xorBlock (streamTag h f cs) (streamTag h f ds)) = z} =
      Nat.card {x : AdjoinRoot modulus //
        (messagePoly cs.flatten).eval x + (messagePoly ds.flatten).eval x = z} := by
    apply Nat.card_congr
    apply Equiv.subtypeEquiv e
    intro h
    rw [stream_xor]
    rfl
  rw [counts]

end QRCS.QMAC
