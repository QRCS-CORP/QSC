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

import Framing

/-! QSA-LEAN-01. Exact QMAC-02 statement for the 32-octet, LE64 profile. -/

set_option autoImplicit false
open Polynomial

namespace QRCS.QMAC

/-- Byte layout, order of the blocks, coefficient positions and unique recovery
for all admitted messages, with no equal-length or leading-coefficient premise. -/
theorem framing :
    (∀ n : ℕ, pad n = 128 :: List.replicate (31 - n % 32) 0 ∧
      (pad n).length = 32 - n % 32 ∧
      (n % 32 = 0 → pad n = 128 :: List.replicate 31 0)) ∧
    (∀ n : ℕ, n < 2^64 →
      (lengthBlock n).val = toLE 8 n ++ (List.replicate 23 0 ++ [1]) ∧
      fromLE ((lengthBlock n).val.take 8) = n) ∧
    (∀ m : Bytes, m.length < 2^64 →
      frame m = body m ++ [lengthBlock m.length] ∧
      serialize (body m) = m ++ pad m.length ∧
      serialize (frame m) = (m ++ pad m.length) ++ (lengthBlock m.length).val ∧
      (frame m).length = m.length / 32 + 2 ∧
      (serialize (frame m)).length = (m.length / 32 + 2) * 32 ∧
      (messagePoly m).coeff 0 = 0 ∧
      (∀ j : ℕ, (frame m).length < j → (messagePoly m).coeff j = 0) ∧
      (∀ i : ℕ, ∀ hi : i < (frame m).length,
        (messagePoly m).coeff ((frame m).length - i) = encode ((frame m)[i]'hi)) ∧
      (messagePoly m).coeff 1 = encode (lengthBlock m.length) ∧
      readCount ((messagePoly m).coeff 1) = m.length) ∧
    (∀ a b : Bytes, a.length < 2^64 → b.length < 2^64 →
      (serialize (frame a) = serialize (frame b) ↔ a = b) ∧
      (frame a = frame b ↔ a = b) ∧
      ((messagePoly a).coeff 1 = (messagePoly b).coeff 1 ↔ a.length = b.length) ∧
      (messagePoly a = messagePoly b ↔ a = b)) := by
  refine ⟨fun n => ⟨rfl, pad_length n, pad_aligned n⟩,
    fun n hn => ⟨rfl, read_length n hn⟩, ?_, ?_⟩
  · intro m hm
    exact ⟨rfl, serialize_body m, serialize_frame m, frame_length m, frame_width m,
      blockPoly_zero (frame m), blockPoly_above (frame m), blockPoly_coeff (frame m),
      count_coeff m, recover_count m hm⟩
  · intro a b ha hb
    refine ⟨⟨bytes_unique a b ha hb, congrArg (fun m => serialize (frame m))⟩,
      ⟨blocks_unique a b ha hb, congrArg frame⟩, ?_,
      ⟨polynomials_unique a b ha hb, congrArg messagePoly⟩⟩
    constructor
    · intro h
      exact (recover_count a ha).symm.trans ((congrArg readCount h).trans (recover_count b hb))
    · intro h
      rw [count_coeff, count_coeff, h]

end QRCS.QMAC
