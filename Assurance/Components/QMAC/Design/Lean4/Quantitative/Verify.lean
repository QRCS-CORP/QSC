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

import QmacExamples

/-! QSA-LEAN-06. Independent full-type and logical dependency checks. -/
set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.QMAC.Quant
open QRCS.QMAC.Auth
open QRCS.Quantitative
noncomputable section

example : (∀ b : Block, readWord (writeWord b) = b) ∧
    (∀ w : Word 32, writeWord (readWord w) = w) ∧
    (∀ {I : Type} (u : Inputs I), Function.Injective (encoded u)) ∧
    (∀ (E : Environment) (k n : Block) (s : Bytes) (i : Fin 32),
      writeWord (derivePair E k n s).1 i =
        E (.joint (writeWord k) (writeWord n) (writeInfo s)) i.val ∧
      writeWord (derivePair E k n s).2 i =
        E (.joint (writeWord k) (writeWord n) (writeInfo s)) (32 + i.val)) ∧
    (∀ {I : Type} (u : Inputs I) (E : Environment) (k : Block),
      encodeTable (keyed (derivePair E) u k) = rowTable E u (writeWord k)) ∧
    (∀ (I : Type) (p : (I → Reply) → Prop),
      prob (fun T : Table I => p (encodeTable T)) = prob p) := QRCS.QMAC.Quant.rowCorrespondence

#print axioms QRCS.QMAC.Quant.rowCorrespondence

example : (∀ {I : Type} (T : Table I) (s : Test I),
      observe (encodeTable T) (translate s) = run T s) ∧
    (∀ {I : Type} {r b : ℕ} (s : Test I), Limited r b s → Charged r b (translate s)) ∧
    (∀ {I C : Type} (E : Environment) (u : Inputs I) (s : C → Test I),
      rowGap E u (liftTest s) = advantage (derivePair E) u s) ∧
    (∀ {I C : Type} (E : Environment) (u : Inputs I) (ok : (C → Reader I) → Prop)
      (r b : ℕ) (ε : ℚ), RowPRF E u ok r b ε →
      JointPRF (derivePair E) u (fun s => ok (liftTest s)) r b ε) := QRCS.QMAC.Quant.transfer

#print axioms QRCS.QMAC.Quant.transfer

example : (∀ (n : ℕ) (m : Bytes), n < 2 ^ 64 → m.length ≤ n →
      valid (degree n) m ∧ (frame m).length ≤ degree n) ∧
    (∀ (q v d t b : ℕ) (r : Prices),
      (usage q v d t b).limit.calls = q + v ∧
      (usage q v d t b).limit.blocks = (q + v) * d ∧
      work r (usage q v d t b).limit =
        r.setup + t + (q + v) * r.callCost + (q + v) * d * r.blockCost +
          (q + v) * r.recordCost + b * r.byteCost) ∧
    (∀ {I C : Type} {d q : ℕ} (D : Derive) (u : Inputs I) (a : C → Plan I d),
      (∀ c, Auth.Budget q 0 (a c)) → real D u a = 0) ∧
    (∀ (v d w k : ℕ),
      ((w : ℚ) / 2 ^ 256 + (v : ℚ) * d / 2 ^ 256 ≤ 1 / 2 ^ k ↔
        (w + v * d) * 2 ^ k ≤ 2 ^ 256)) ∧
    (∀ (v d w k : ℕ), 0 < d → w * 2 ^ k ≤ 2 ^ 256 →
      ((w + v * d) * 2 ^ k ≤ 2 ^ 256 ↔ v ≤ checkCap d w k)) := QRCS.QMAC.Quant.limits

#print axioms QRCS.QMAC.Quant.limits

example : ∀ {I C : Type} [Finite I] [Finite C] [Nonempty C] {d q v : ℕ}
      (E : Environment) (u : Inputs I) (a : C → Plan I d)
      (r : Prices) (t b : ℕ) (allow : ℕ → (C → Reader I) → Prop) (ε : ℚ),
      (∀ c, Auth.Budget q v (a c)) →
      allow (work r (usage q v d t b).limit) (liftTest (reduction u a)) →
      RowPRF E u (allow (work r (usage q v d t b).limit)) (q + v) ((q + v) * d) ε →
      (∀ c, Charged (q + v) ((q + v) * d) (liftTest (reduction u a) c)) ∧
      rowGap E u (liftTest (reduction u a)) = |real (derivePair E) u a - ideal u a| ∧
      ideal u a ≤ min 1 ((v : ℚ) * d / 2 ^ 256) ∧
      real (derivePair E) u a ≤ ceiling (usage q v d t b) (losses ε) .forgery ∧
      real (derivePair E) u a ≤ min 1 (ε + (v : ℚ) * d / 2 ^ 256) ∧
      (∀ k : ℕ, (ε + (v : ℚ) * d / 2 ^ 256) * 2 ^ k ≤ 1 →
        real (derivePair E) u a ≤ 1 / 2 ^ k) ∧
      (∀ w k : ℕ, ε ≤ (w : ℚ) / 2 ^ 256 → 0 < d → w * 2 ^ k ≤ 2 ^ 256 →
        v ≤ checkCap d w k → real (derivePair E) u a ≤ 1 / 2 ^ k) := QRCS.QMAC.Quant.authentication

#print axioms QRCS.QMAC.Quant.authentication

example : degree 0 = 2 ∧ degree 31 = 2 ∧ degree 32 = 3 ∧
    degree (2 ^ 20) = 32770 ∧ degree (2 ^ 64 - 1) = 2 ^ 59 + 1 ∧
    Auth.Budget 1 2 examplePlan ∧
    (∀ R : Table Unit, wins exampleInputs R (fun _ => none) examplePlan ↔
      tag (R ()) [0] = tag (R ()) []) ∧
    (∀ {I C : Type} [Finite I] [Finite C] [Nonempty C] {q : ℕ}
      (E : Environment) (u : Inputs I) (a : C → Plan I (degree (2 ^ 20)))
      (r : Prices) (t b : ℕ) (allow : ℕ → (C → Reader I) → Prop),
      (∀ c, Auth.Budget q (2 ^ 32) (a c)) →
      ideal u a < 1 / 2 ^ 208 ∧
      (allow (work r (usage q (2 ^ 32) (degree (2 ^ 20)) t b).limit)
        (liftTest (reduction u a)) →
      RowPRF E u (allow (work r (usage q (2 ^ 32) (degree (2 ^ 20)) t b).limit))
        (q + 2 ^ 32) ((q + 2 ^ 32) * degree (2 ^ 20)) (1 / 2 ^ 129) →
      real (derivePair E) u a ≤ 1 / 2 ^ 128)) := QRCS.QMAC.Quant.examples

#print axioms QRCS.QMAC.Quant.examples

end
end QRCS.QMAC.Quant
