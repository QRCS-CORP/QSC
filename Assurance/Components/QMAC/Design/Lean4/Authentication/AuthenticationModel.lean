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

import AuthReduction

/-! QSA-LEAN-01. Conditional full-tag authentication for QMAC-05. -/

set_option autoImplicit false
namespace QRCS.QMAC
open Auth

/-- The two types of derivation input, exact reduction costs, adaptive
ideal loss, conditional keyed loss and its one-verification corollary. -/
theorem forgeryBound :
    (∀ k : Pair, ∀ m : Bytes, ∀ t : Block,
      count (fun x => tag (replaceKey none k x) m = t) = 1) ∧
    (∀ k : Pair, ∀ m : Bytes, ∀ b t : Block, b ≠ t →
      count (fun x => tag (replaceKey (some (m, b)) k x) m = t) = 0) ∧
    (∀ {I : Type} {d : ℕ} [Finite I], ∀ s : History I, legal d s →
      ∀ i : I, ∀ m : Bytes, ∀ t : Block, valid d m → s i ≠ some (m, t) →
        count (fun T => consistent s T ∧ tag (T i) m = t) * Nat.card Block ≤
          count (consistent s) * (if s i = none then 1 else d)) ∧
    (∀ {I C : Type} [Finite I] [Finite C] [Nonempty C] {d q v : ℕ},
      ∀ D : Derive, ∀ u : Inputs I, ∀ a : C → Plan I d, (∀ c, Budget q v (a c)) →
        (∀ c, Limited (q + v) ((q + v) * d) (reduction u a c)) ∧
        advantage D u (reduction u a) = |real D u a - ideal u a| ∧
        ideal u a ≤ min 1 (((v : ℚ) * d) / (2 : ℚ)^256) ∧
        (∀ allowed : (C → Test I) → Prop, ∀ ε : ℚ,
          allowed (reduction u a) → JointPRF D u allowed (q + v) ((q + v) * d) ε →
          real D u a ≤ min 1 (ε + ((v : ℚ) * d) / (2 : ℚ)^256))) ∧
    (∀ {I C : Type} [Finite I] [Finite C] [Nonempty C] {d q : ℕ},
      ∀ D : Derive, ∀ u : Inputs I, ∀ a : C → Plan I d, (∀ c, Budget q 1 (a c)) →
        ∀ allowed : (C → Test I) → Prop, ∀ ε : ℚ,
          allowed (reduction u a) → JointPRF D u allowed (q + 1) ((q + 1) * d) ε →
          real D u a ≤ min 1 (ε + (d : ℚ) / (2 : ℚ)^256)) := by
  refine ⟨fresh_count, changed_tag_count, @branch_bound, ?_, ?_⟩
  · intro I C _ _ _ d q v D u a cap
    exact ⟨reduction_cost u a cap, advantage_eq D u a, ideal_bound u a cap,
      real_bound D u a cap⟩
  · intro I C _ _ _ d q D u a cap allowed ε member prf
    simpa only [Nat.cast_one, one_mul] using real_bound D u a cap allowed ε member prf

end QRCS.QMAC
