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

import DifferenceModel

/-! Check the full QMAC-04 proposition and the transitive logical dependencies. -/

set_option autoImplicit false
set_option format.width 240
open Polynomial QRCS.QMAC

example :
    Nat.card (AdjoinRoot modulus) = 2^256 ∧ Nat.card Block = 2^256 ∧
    (∀ a b : Bytes, ∀ z : AdjoinRoot modulus, ∀ d : ℕ,
      a.length < 2^64 → b.length < 2^64 → a ≠ b →
      a.length / 32 + 2 ≤ d → b.length / 32 + 2 ≤ d →
      offsetPoly a b z ≠ 0 ∧ (offsetPoly a b z).natDegree ≤ d ∧
      Nat.card {x : AdjoinRoot modulus //
        (messagePoly a).eval x + (messagePoly b).eval x = z} ≤ min (2^256) d ∧
      uniformProb (fun x => (messagePoly a).eval x + (messagePoly b).eval x = z)
        ≤ min 1 ((d : ℚ) / (2 : ℚ)^256)) ∧
    (∀ cs ds : List Bytes, ∀ f : Block, ∀ z : AdjoinRoot modulus, ∀ d : ℕ,
      cs.flatten.length < 2^64 → ds.flatten.length < 2^64 → cs.flatten ≠ ds.flatten →
      cs.flatten.length / 32 + 2 ≤ d → ds.flatten.length / 32 + 2 ≤ d →
      uniformBlockProb (fun h => encode (xorBlock (streamTag h f cs) (streamTag h f ds)) = z)
        ≤ min 1 ((d : ℚ) / (2 : ℚ)^256)) := QRCS.QMAC.differenceBound

#print axioms QRCS.QMAC.differenceBound
