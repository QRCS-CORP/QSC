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

import KeyReduction

/-! QSA-LEAN-13. Registered type and dependency audit for L13-08. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
set_option maxHeartbeats 1200000
namespace QRCS.KeccakSecurity
open QRCS.QMAC QRCS.QMAC.Auth QRCS.QMAC.Quant
open QRCS.Quantitative QRCS.Integration.Qmac
noncomputable section

example :
    ∀ {I C : Type} [Finite I] [Finite C] [Nonempty C] {d q v : ℕ}
      (E : Environment) (u : Inputs I) (a : C → Plan I d)
      (r : Prices) (t b m : ℕ) (allow : ℕ → (C → Reader I) → Prop) (η δ : ℚ),
      fits u →
      (∀ i, (QRCS.SP800185.header 136 (u i).1.val (u i).2).length / 136 + 1 ≤ m) →
      (∀ c, QRCS.QMAC.Auth.Budget q v (a c)) →
      allow (work r (usage q v d t b).limit) (liftTest (reduction u a)) →
      FixedEstimate u (allow (work r (usage q v d t b).limit))
        (q + v) ((q + v) * d) m η →
      SpongeEstimate (q + v) ((q + v) * m) δ →
      (∀ z, Metered (addressBytes u) (q + v) ((q + v) * m)
        (compileReader (liftTest (reduction u a)) z)) ∧
      real (derivePair (rows E)) u a ≤ min 1 (η + δ + (v : ℚ) * d / 2 ^ 256) ∧
      (∀ k : ℕ, (η + δ + (v : ℚ) * d / 2 ^ 256) * 2 ^ k ≤ 1 →
        real (derivePair (rows E)) u a ≤ 1 / 2 ^ k) := QRCS.KeccakSecurity.authenticationBound
#print axioms QRCS.KeccakSecurity.authenticationBound

end
end QRCS.KeccakSecurity
