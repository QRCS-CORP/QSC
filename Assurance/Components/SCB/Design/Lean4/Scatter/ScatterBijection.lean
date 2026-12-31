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

import ScatterPerm
import ScatterBytes
import ScatterSchedule

/-! QSA-LEAN-02. SCB-02 covers the complete public scatter schedule. -/

set_option autoImplicit false
namespace QRCS.SCB
open Model

/-- Every admitted MiB count selects a line permutation with an explicit
inverse. Each successful fill writes every byte exactly once. The address
sequence is independent of all copied values for every public fill count. -/
theorem scatterBijection :
    ∀ m : Nat, ∀ hm : 0 < m, m ≤ 128 →
    workspace m = m * 2^20 ∧
    64 * lineCount m = workspace m ∧
    (workspace m / 64 = lineCount m ∧ rawLanes m = 4 * m ∧
      0 < rawLanes m ∧ lanes m = 4 * m ∧ rows m = 4096) ∧
    (∀ r j : Nat, r < rows m → j < lanes m →
      lanes m * r + j < lineCount m ∧ r + j * rows m < lineCount m ∧
      scatter m (lanes m * r + j) = r + j * rows m) ∧
    (∀ i : Nat, i < lineCount m →
      ∃ r j : Nat, r < rows m ∧ j < lanes m ∧ lanes m * r + j = i ∧
        r + j * rows m = scatter m i ∧
        (∀ a b : Nat, a < rows m → b < lanes m → lanes m * a + b = i → a = r ∧ b = j)) ∧
    ((∀ i : Fin (lineCount m), (destination m hm i).val =
        i.val / (4 * m) + 4096 * (i.val % (4 * m))) ∧
      (∀ j : Fin (lineCount m), (visit m hm j).val =
        j.val / 4096 + (4 * m) * (j.val % 4096)) ∧
      (∀ i, visit m hm (destination m hm i) = i) ∧
      (∀ j, destination m hm (visit m hm j) = j) ∧
      Function.Injective (destination m hm) ∧
      (∀ j : Fin (lineCount m), ∃ i, destination m hm i = j)) ∧
    (∀ i : Nat, i < lineCount m →
      64 * scatter m i + 64 ≤ workspace m ∧
      (∀ off : Nat, off < 64 → 64 * scatter m i + off < workspace m) ∧
      (∀ bits : Nat, bits = 32 ∨ bits = 64 →
        lineCount m < 2^bits ∧ workspace m < 2^bits ∧
        64 * scatter m i + 63 < 2^bits ∧ 64 * scatter m i + 64 < 2^bits)) ∧
    (∀ i j : Nat, i < lineCount m → j < lineCount m → i ≠ j →
      64 * scatter m i + 64 ≤ 64 * scatter m j ∨
      64 * scatter m j + 64 ≤ 64 * scatter m i) ∧
    (∀ b : Nat, b < workspace m →
      ∃ i off : Nat, i < lineCount m ∧ off < 64 ∧ 64 * scatter m i + off = b ∧
        ∀ j k : Nat, j < lineCount m → k < 64 → 64 * scatter m j + k = b →
          j = i ∧ k = off) ∧
    populated m (scatter m) ∧
    (∀ table : Nat → Nat, populated m table →
      ∀ i : Nat, i < lineCount m → table i = scatter m i) ∧
    (∀ c : Nat,
      ((schedule c m).length = c ∧
        ∀ pass, pass < c → ∃ events, (schedule c m)[pass]? = some events ∧
          events.length = lineCount m ∧
          ∀ i, i < lineCount m → events[i]? = some (i, 64 * scatter m i, 64) ∧
            64 * scatter m i + 63 < workspace m) ∧
      (∀ tables : Tables, ∀ data : Payloads,
        (∀ pass, pass < c → populated m (tables pass)) →
        trace c m tables data = schedule c m) ∧
      (∀ a b : Tables, ∀ x y : Payloads,
        (∀ pass, pass < c → populated m (a pass)) →
        (∀ pass, pass < c → populated m (b pass)) →
        trace c m a x = trace c m b y)) := by
  intro m hm hmax
  refine ⟨rfl, (lineAccounting m).1, table_dimensions m hm,
    fun r j => table_write m r j hm, fun i => table_unique m i hm, permutation m hm,
    ?_, fun i j => writes_disjoint m i j hm, fun b => byte_unique m b hm,
    table_exists m hm, fun t ht i hi => table_read m i hm hi t ht, ?_⟩
  · intro i hi
    exact ⟨write_interval m i hm hi, fun off => writeWithinWorkspace m i off hm hi,
      fun bits => size_fits m i bits hm hmax hi⟩
  · intro c
    exact ⟨schedule_shape c m hm, trace_schedule c m hm, same_trace c m hm⟩

end QRCS.SCB
