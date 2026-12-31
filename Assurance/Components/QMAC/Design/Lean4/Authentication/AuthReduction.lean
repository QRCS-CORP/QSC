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

import AuthOracle
import AuthIdeal

/-!
QMAC-05. A joint pseudorandom-function premise and a concrete reduction.
The ideal experiment uses all functions to pairs, independently of the tape.
The real experiment uses a single independent uniform master key.
-/

set_option autoImplicit false
namespace QRCS.QMAC.Auth
noncomputable section

/-- One secret key, a public nonce and public customization, yielding H and F. -/
abbrev Derive := Block → Block → Bytes → Pair

variable {I C : Type} {d q v : ℕ}

/-- The same key is used at every input. Nonce and customization have
distinct positions in the input to the joint derivation. -/
def keyed (D : Derive) (u : Inputs I) (key : Block) : Table I :=
  fun i => D key (u i).1 (u i).2

/-- First fresh acceptance with the keyed derivation. -/
def real (D : Derive) (u : Inputs I) (a : C → Plan I d) : ℚ :=
  prob (fun z : C × Block => firstFresh u (a z.1) (keyed D u z.2))

/-- Absolute difference in Boolean output probabilities. The test gets a
joint pair per call, never the key or direct access to the sampled table. -/
def advantage (D : Derive) (u : Inputs I) (test : C → Test I) : ℚ :=
  |prob (fun z : C × Block => run (keyed D u z.2) (test z.1) = true) -
   prob (fun z : C × Table I => run z.2 (test z.1) = true)|

/-- A resource class includes the computational costs of the adversary,
table handling, serialization and comparisons. Membership of the compiled
test is an explicit obligation. The premise is about oracle tests only. -/
def JointPRF (D : Derive) (u : Inputs I) (allowed : (C → Test I) → Prop)
    (calls blocks : ℕ) (ε : ℚ) : Prop :=
  0 ≤ ε ∧ ∀ test, allowed test → (∀ c, Limited calls blocks (test c)) →
    advantage D u test ≤ ε

/-- Both game hops use exactly the same distinguisher. -/
theorem advantage_eq (D : Derive) (u : Inputs I) (a : C → Plan I d) :
    advantage D u (reduction u a) = |real D u a - ideal u a| := by
  simp only [advantage, reduction, simulate_eq, real, ideal, firstFresh]

/-- The actual reduction uses at most q + v calls and (q + v)d block steps. -/
theorem reduction_cost (u : Inputs I) (a : C → Plan I d)
    (cap : ∀ c, Budget q v (a c)) (c : C) :
    Limited (q + v) ((q + v) * d) (reduction u a c) :=
  simulate_limited _ _ _ (cap c)

/-- Exact loss of this reduction under the given joint PRF hypothesis. -/
theorem real_bound [Finite I] [Finite C] [Nonempty C]
    (D : Derive) (u : Inputs I) (a : C → Plan I d) (cap : ∀ c, Budget q v (a c))
    (allowed : (C → Test I) → Prop) (ε : ℚ)
    (member : allowed (reduction u a))
    (prf : JointPRF D u allowed (q + v) ((q + v) * d) ε) :
    real D u a ≤ min 1 (ε + ((v : ℚ) * d) / (2 : ℚ)^256) := by
  have delta := prf.2 _ member (reduction_cost u a cap)
  rw [advantage_eq] at delta
  have hop := le_trans (le_abs_self _) delta
  refine le_min (prob_one _) ?_
  exact (sub_le_iff_le_add.mp hop).trans
    (add_le_add_right ((ideal_bound u a cap).trans (min_le_right _ _)) _)

end
end QRCS.QMAC.Auth
