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

/-! QSA-LEAN-12. Exact statement and dependency checks for SCB. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.Integration.Scb
open QRCS.SCB QRCS.SCB.Model QRCS.SCB.Ideal QRCS.Keccak QRCS.SP800185
noncomputable section

example :
    ∀ (other : QRCS.Quantitative.Environment) (d : Config),
      (∀ (a : Address) (n : Nat), n ≤ Quant.span d a →
        (Quant.row (environment other) d a).take n =
          squeeze keccakF (rate d.p) (feed fixed (rate d.p) fresh a.input).lanes n) ∧
      (∀ (q : Query) (b : Nat) (proposal : Bytes), b ≤ d.budget → legal d b q = true →
        (answer (Quant.fixed (environment other) d) q.addr proposal).take q.want =
          encoded (rate d.p) q.addr.input q.want) := QRCS.Integration.Scb.encodedRows
#print axioms QRCS.Integration.Scb.encodedRows

example :
    ∀ (other : QRCS.Quantitative.Environment) (d : Config) (seed key buf tape : Bytes),
      (Quant.row (environment other) d (startAddr d seed)).take (width d.p) =
        cshake (xof d.p) seed scbName d.info (width d.p) ∧
      (Quant.row (environment other) d (streamAddr d key)).take (fillSize d) =
        shake (xof d.p) key (fillSize d) ∧
      (Quant.row (environment other) d (streamAddr d key)).take d.n =
        shake (xof d.p) key d.n ∧
      (Quant.row (environment other) d (digestAddr d key buf tape)).take (width d.p) =
        sha3 (hashMode d.p) (hashPrefix d.mem key buf (blocks d tape) (lineCount d.mem)) := QRCS.Integration.Scb.operations
#print axioms QRCS.Integration.Scb.operations

example :
    ∀ (other : QRCS.Quantitative.Environment) (d : Config) (key : Bytes),
      (∀ i : Nat, i < lineCount d.mem →
        blocks d (Quant.row (environment other) d (streamAddr d key)) i =
          fillBlock fixed d.p key i) ∧
      (∀ n : Nat, expand fixed d.p key n = shake (xof d.p) key n) := QRCS.Integration.Scb.blockStream
#print axioms QRCS.Integration.Scb.blockStream

example :
    ∀ (other : QRCS.Quantitative.Environment) (d : Config) (seed : Bytes),
      (Quant.release (environment other) d seed).output =
        passes d (cshake (xof d.p) seed scbName d.info (width d.p))
          (zeroWorkspace d.mem) d.cpu ∧
      (Quant.release (environment other) d seed).output.length = d.n := QRCS.Integration.Scb.generation
#print axioms QRCS.Integration.Scb.generation

end
end QRCS.Integration.Scb
