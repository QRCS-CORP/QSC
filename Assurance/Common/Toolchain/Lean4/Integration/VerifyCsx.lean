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

import CsxIntegration

/-! QSA-LEAN-12. Exact statement and dependency checks for CSX. -/

set_option autoImplicit false
set_option exponentiation.threshold 2048
set_option maxHeartbeats 900000
namespace QRCS.Integration.Csx
open QRCS.Keccak QRCS.SP800185
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
noncomputable section

example :
    ∀ (p : Profile) (E : QRCS.Quantitative.Environment) (d : Domain) (m : Master p),
      let x := cshake .qsc512 (wire (List.ofFn m)) (wire (KeyModel.effectiveName d.info)) [] 136
      (KeyModel.effectiveName d.info).length = 14 ∧
      wire (List.ofFn (joint p concrete d m).1) = x.take 64 ∧
      wire (List.ofFn (joint p concrete d m).2) = x.drop 72 ∧
      QRCS.CSX.Quant.pieces (QRCS.CSX.Quant.rows concrete E) d p m =
        (QRCS.CSX.Quant.toOctets (joint p concrete d m).1,
          QRCS.CSX.Quant.toOctets (joint p concrete d m).2) := QRCS.Integration.Csx.keySlices
#print axioms QRCS.Integration.Csx.keySlices

example :
    ∀ (p : Profile) (m : Mac) (x : List Byte),
      view (feed p bitState m x) = QRCS.SCB.feed fixed (rate p) (view m) (wire x) := QRCS.Integration.Csx.progressBytes
#print axioms QRCS.Integration.Csx.progressBytes

example :
    ∀ (p : Profile) (m : Mac), m.buf.length < rate p →
      view (finish p bitState m).2 = endState p (view m) ∧
      wire (finish p bitState m).1 =
        squeeze keccakF (rate p) (endState p (view m)).lanes (tagBytes p) := QRCS.Integration.Csx.seal
#print axioms QRCS.Integration.Csx.seal

example :
    ∀ (p : Profile) (key : MacKey p) (L : Nat),
      (∀ i : Addr L, wire (List.ofFn (tagOracle p concrete key i)) =
        kmac (modeAt (rate p)) (wire (List.ofFn key)) (wire (raw i)) [] (tagBytes p)) ∧
      (∀ (h : Header) (ct : Bytes), volume h ct.length ≤ L →
        wire (List.ofFn (tagOracle p concrete key (location L h ct))) =
          kmac (modeAt (rate p)) (wire (List.ofFn key)) (wire (encoded h ct)) [] (tagBytes p)) := QRCS.Integration.Csx.freshTags
#print axioms QRCS.Integration.Csx.freshTags

example :
    ∀ (p : Profile) (key : MacKey p) (h : QRCS.CSX.Online.History),
      (QRCS.CSX.Online.chainState p concrete key h).cur = QRCS.CSX.Online.cursor h ∧
      (QRCS.CSX.Online.chainState p concrete key h).mac.buf.length < rate p ∧
      view (QRCS.CSX.Online.chainState p concrete key h).mac = historyBytes p key h ∧
      (∀ (L : Nat) (i : QRCS.CSX.Online.Node L), i.val = h →
        wire (List.ofFn (QRCS.CSX.Online.chainTag p concrete key i)) =
          squeeze keccakF (rate p) (historyBytes p key h).lanes (tagBytes p)) := QRCS.Integration.Csx.history
#print axioms QRCS.Integration.Csx.history

end
end QRCS.Integration.Csx
