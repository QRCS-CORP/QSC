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

import ScatterBase

/-! SCB-02. The two directions are total maps of the same finite interval. -/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- The line selected at a given step, with its range certified. -/
def destination (m : Nat) (hm : 0 < m) (i : Fin (lineCount m)) : Fin (lineCount m) :=
  ⟨scatter m i.val, ((scatterInverseLaws m hm).1 i.val i.isLt).1⟩

/-- The step visiting a given destination, with its range certified. -/
def visit (m : Nat) (hm : 0 < m) (j : Fin (lineCount m)) : Fin (lineCount m) :=
  ⟨unscatter m j.val, ((scatterInverseLaws m hm).2 j.val j.isLt).1⟩

/-- The two compositions are identities. Injectivity follows by applying
the inverse, and the inverse itself supplies a preimage of every line. -/
theorem permutation (m : Nat) (hm : 0 < m) :
    (∀ i : Fin (lineCount m), (destination m hm i).val =
      i.val / (4 * m) + 4096 * (i.val % (4 * m))) ∧
    (∀ j : Fin (lineCount m), (visit m hm j).val =
      j.val / 4096 + (4 * m) * (j.val % 4096)) ∧
    (∀ i, visit m hm (destination m hm i) = i) ∧
    (∀ j, destination m hm (visit m hm j) = j) ∧
    Function.Injective (destination m hm) ∧
    (∀ j : Fin (lineCount m), ∃ i, destination m hm i = j) := by
  have left (i : Fin (lineCount m)) : visit m hm (destination m hm i) = i :=
    Fin.ext ((scatterInverseLaws m hm).1 i.val i.isLt).2
  have right (j : Fin (lineCount m)) : destination m hm (visit m hm j) = j :=
    Fin.ext ((scatterInverseLaws m hm).2 j.val j.isLt).2
  refine ⟨fun _ => rfl, fun _ => rfl, left, right, ?_, fun j => ⟨visit m hm j, right j⟩⟩
  intro i j h
  exact (left i).symm.trans ((congrArg (visit m hm) h).trans (left j))

end QRCS.SCB.Model
