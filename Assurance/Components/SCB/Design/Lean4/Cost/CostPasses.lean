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

import CostTranscript

/-!
SCB-03. Relate the per-copy fields to the SCB-02 write trace. Count
workspace inputs by summing the individual line events over all fills.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- A pass contains exactly L copies, 16L index bytes and 4m workspace updates. -/
theorem pass_counts (m : Nat) (table : Nat → Nat) :
    let xs := fillInputs m table (lineCount m)
    xs.length = lineCount m ∧ indexBytes xs = 16 * lineCount m ∧
      bufferBytes xs = 4 * m * workspace m := by
  dsimp only
  refine ⟨by rw [fillInputs, List.length_map, List.length_range], ?_, ?_⟩
  · rw [prefix_indices, indexTranscriptBytes]
  · rw [prefix_buffer]
    simpa only [Nat.one_mul] using fullBufferBytes m 1

/-- Line i is followed by LE64(i) and LE64(the destination line).
The observed write has the corresponding byte offset. -/
theorem pass_correspondence (m c : Nat) (hm : 0 < m)
    (tables : Tables) (data : Payloads) (ht : ∀ p, p < c → populated m (tables p))
    (p : Nat) (hp : p < c) :
    ∃ events xs, (trace c m tables data)[p]? = some events ∧
      (generationInputs m c tables)[p]? = some xs ∧
      events.length = lineCount m ∧ xs.length = lineCount m ∧
      indexBytes xs = 16 * lineCount m ∧ bufferBytes xs = 4 * m * workspace m ∧
      ∀ i, i < lineCount m →
        events[i]? = some (i, 64 * scatter m i, 64) ∧
        xs[i]? = some ⟨indexLE64 i, indexLE64 (scatter m i),
          if (i + 1) % 4096 = 0 then workspace m else 0⟩ := by
  rw [trace_schedule c m hm tables data ht]
  obtain ⟨events, atPass, len, atLine⟩ := (schedule_shape c m hm).2 p hp
  obtain ⟨count, fields, total⟩ := pass_counts m (tables p)
  refine ⟨events, fillInputs m (tables p) (lineCount m), atPass, ?_, len,
    count, fields, total, ?_⟩
  · rw [generationInputs, List.getElem?_map, List.getElem?_range hp,
      Option.map_some, (lineAccounting m).2]
  · intro i hi
    refine ⟨(atLine i hi).1, ?_⟩
    rw [fillInputs, List.getElem?_map, List.getElem?_range hi, Option.map_some,
      lineInput, table_read m i hm hi (tables p) (ht p hp)]

/-- A new table is used on each pass. Summation counts all such passes
without requiring any relation between the contents of different tables. -/
theorem total_inputs (m c : Nat) (tables : Tables) :
    (generationInputs m c tables).length = c ∧
    ((generationInputs m c tables).map indexBytes).sum = c * (16 * lineCount m) ∧
    ((generationInputs m c tables).map bufferBytes).sum = c * (4 * m) * workspace m := by
  refine ⟨by rw [generationInputs, List.length_map, List.length_range], ?_⟩
  induction c with
  | zero => simp [generationInputs]
  | succ c ih =>
    have step : generationInputs m (c + 1) tables =
        generationInputs m c tables ++ [fillInputs m (tables c) (lineCount m)] := by
      rw [generationInputs, generationInputs, List.range_succ, List.map_append,
        List.map_singleton, (lineAccounting m).2]
    obtain ⟨_, fields, total⟩ := pass_counts m (tables c)
    simp only [step, List.map_append, List.map_singleton, List.sum_append, List.sum_cons,
      List.sum_nil, Nat.add_zero, ih.1, ih.2, fields, total, Nat.succ_mul, Nat.add_mul, and_self]

end QRCS.SCB.Model
