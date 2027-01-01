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

import QmacIntegration

/-! QSA-LEAN-12. Exact statement and dependency checks for QMAC. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.Integration.Qmac
open QRCS.QMAC QRCS.QMAC.Auth QRCS.QMAC.Quant QRCS.Quantitative QRCS.SP800185
noncomputable section

example :
    ∀ (E : Environment) (k n : Block) (s : Bytes) (len : Nat),
      plain n.val s = false ∧
      header 136 n.val s = bytepad 136 (([2, 1, 0] ++ n.val) ++ encodeString s) ∧
      (s.length * 8 < 2^64 → splitString (encodeString s) = (s, [])) ∧
      (cshake .shake256 k.val n.val s len).length = len ∧
      cshake .shake256 k.val n.val s len =
        QRCS.Keccak.sponge QRCS.Keccak.fixed 136 0x04 (header 136 n.val s ++ k.val) len ∧
      (∀ i : Nat, i < len →
        (rows E (.joint (writeWord k) (writeWord n) (writeInfo s)) i).toFin =
          (cshake .shake256 k.val n.val s len).getD i 0) := QRCS.Integration.Qmac.jointRow
#print axioms QRCS.Integration.Qmac.jointRow

example :
    ∀ (E : Environment) (k n : Block) (s : Bytes),
      derivePair (rows E) k n s = (hashKey k n s, maskKey k n s) ∧
      (derivePair (rows E) k n s).1.val = (cshake .shake256 k.val n.val s 64).take 32 ∧
      (derivePair (rows E) k n s).2.val = (cshake .shake256 k.val n.val s 64).drop 32 ∧
      (derivePair (rows E) k n s).1.val ++ (derivePair (rows E) k n s).2.val =
        cshake .shake256 k.val n.val s 64 := QRCS.Integration.Qmac.extraction
#print axioms QRCS.Integration.Qmac.extraction

example :
    ∀ {I : Type} (E : Environment) (u : Inputs I) (k : Block) (i : I) (cs : List Bytes),
      encodeTable (keyed (derivePair (rows E)) u k) = rowTable (rows E) u (writeWord k) ∧
      keyed (derivePair (rows E)) u k i =
        (hashKey k (u i).1 (u i).2, maskKey k (u i).1 (u i).2) ∧
      tag (keyed (derivePair (rows E)) u k i) cs.flatten =
        streamTag (hashKey k (u i).1 (u i).2) (maskKey k (u i).1 (u i).2) cs ∧
      encode (tag (keyed (derivePair (rows E)) u k i) cs.flatten) =
        (messagePoly cs.flatten).eval (encode (hashKey k (u i).1 (u i).2)) +
          encode (maskKey k (u i).1 (u i).2) := QRCS.Integration.Qmac.keyedTags
#print axioms QRCS.Integration.Qmac.keyedTags

end
end QRCS.Integration.Qmac
