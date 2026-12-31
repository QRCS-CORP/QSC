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

import CostHeap
import CostPasses

/-! QSA-LEAN-02. SCB-03 covers successful generation for both SCB profiles. -/

set_option autoImplicit false
namespace QRCS.SCB
open Model

/-- The peak counts the workspace and one index table. The two LE64 fields
and the periodic workspace inputs are counted separately. Their respective
totals exclude the key and SHA3 padding. The per-line result relates the
fields to the actual slot and destination in the SCB-02 schedule. -/
theorem costAccounting :
    ∀ m c : Nat, 0 < m → m ≤ 128 → 0 < c → c ≤ 1000 →
    workspace m = m * 2^20 ∧ lineCount m = workspace m / 64 ∧
    (∀ w : Nat, w = 4 ∨ w = 8 →
      (generationHeap m w c).peak = workspace m + lineCount m * w ∧
      (generationHeap m w c).live = 0 ∧
      (generationHeap m w c).peak < 2^(8 * w) ∧
      ∀ p, p < c → heapThroughFills m w (p+1) =
        ⟨workspace m, workspace m + lineCount m * w⟩) ∧
    (generationHeap m 4 c).peak = 1114112 * m ∧
    (generationHeap m 8 c).peak = 1179648 * m ∧
    (∀ v : Nat, (indexLE64 v).length = 8 ∧
      ∀ j : Nat, j < 8 → (indexLE64 v)[j]?.map Fin.val = some ((v / 2^(8 * j)) % 256)) ∧
    (∀ i : Nat, i < lineCount m → i < 2^64 ∧ scatter m i < 2^64) ∧
    (∀ table : Nat → Nat, ∀ n : Nat, n ≤ lineCount m →
      let part := (fillInputs m table (lineCount m)).take n
      indexBytes part = 16 * n ∧ bufferBytes part = (n / 4096) * workspace m) ∧
    absorptions (lineCount m) = 4 * m ∧
    (∀ tables : Tables,
      (generationInputs m c tables).length = c ∧
      ((generationInputs m c tables).map indexBytes).sum = c * (16 * lineCount m) ∧
      ((generationInputs m c tables).map bufferBytes).sum = c * (4 * m) * workspace m) ∧
    populated m (scatter m) ∧
    (∀ tables : Tables, ∀ data : Payloads, (∀ p, p < c → populated m (tables p)) →
      ∀ p, p < c →
        ∃ events xs, (trace c m tables data)[p]? = some events ∧
          (generationInputs m c tables)[p]? = some xs ∧
          events.length = lineCount m ∧ xs.length = lineCount m ∧
          indexBytes xs = 16 * lineCount m ∧ bufferBytes xs = 4 * m * workspace m ∧
          ∀ i, i < lineCount m →
            events[i]? = some (i, 64 * scatter m i, 64) ∧
            xs[i]? = some ⟨indexLE64 i, indexLE64 (scatter m i),
              if (i + 1) % 4096 = 0 then workspace m else 0⟩) := by
  intro m c hm hmax hc _
  refine ⟨rfl, (lineAccounting m).2.symm, ?_, ?_, ?_, index_octets,
    fun i => fields_fit m i hm hmax, prefix_amounts m, ?_, total_inputs m c,
    table_exists m hm, pass_correspondence m c hm⟩
  · intro w hw
    obtain ⟨peak, freed⟩ := heap_exact m w c hc
    exact ⟨peak, freed, peak.symm ▸ heap_fits m w hmax hw, fun p _ => heap_after_fill m w p⟩
  · exact (heap_exact m 4 c hc).1.trans (liveBuffers m).1
  · exact (heap_exact m 8 c hc).1.trans (liveBuffers m).2
  · rw [countedAbsorptions]
    exact Nat.mul_div_cancel_left (4 * m) (by decide : 0 < (4096 : Nat))

end QRCS.SCB
