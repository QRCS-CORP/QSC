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

import SeedBound

/-! QSA-LEAN-02. SCB-05, conditional on the declared ideal interfaces. -/

set_option autoImplicit false
namespace QRCS.SCB
open Ideal

/-- For one fresh uniform seed with successful generation, compare the
ideal-function SCB execution to independent uniform bytes. The two games
share a finite classical observer, query cap and byte budget. All random
choices and repeated answers are specified by the experiments themselves. -/
theorem seededOutput :
    (∀ p : Profile, population p = 2 ^ (8 * width p)) ∧
    (∀ k : Nat, 2 * pairs k = k * (k - 1)) ∧
    (∀ p : Profile, Admitted (exampleConfig p)) ∧
    (∀ T : Table, ∀ a b : Address, ∀ x value : Bytes, T b = some value → install T a x b = some value) ∧
    (∀ T : Table, ∀ a : Address, ∀ x y : Bytes, ∀ u v : Nat, u ≤ v →
      ((answer (install T a x) a y).take v).take u = (answer T a x).take u) ∧
    (∀ d : Config, Admitted d →
      (∀ x : Bytes, x.length = width d.p →
        candidate d (startAddr d x) = x ∧ candidate d (streamAddr d x) = x ∧
        ∀ buf stream : Bytes, candidate d (digestAddr d x buf stream) = x) ∧
      (∀ stream : Bytes, fillSize d ≤ stream.length →
        ∀ i : Nat, i < QRCS.SCB.Model.lineCount d.mem → (blocks d stream i).length = 64) ∧
      (words (width d.p)).flatMap (fun a =>
        (words (spanSize d - width d.p)).map (fun b => a ++ b)) = words (spanSize d) ∧
      (words (spanSize d)).map (List.take d.n) =
        (words d.n).flatMap (fun a => List.replicate (256^(spanSize d - d.n)) a) ∧
      (hidden d).length = (population d.p) ^ (d.cpu + 2) ∧
      (d.q ≤ 2^32 → loss d < 2^42 ∧ 2^42 < population d.p) ∧
      ∀ coins : List Strategy, 0 < coins.length →
        0 < (tapes d coins).length * (hidden d).length ∧
        hits (tapes d coins) (hidden d) (fun t _ => ideal d t) =
          ((tapes d coins).filter (ideal d)).length * (hidden d).length ∧
        (∀ t ∈ tapes d coins,
          ((hidden d).filter (exceptional d t)).length * population d.p ≤
            (hidden d).length * loss d ∧
          ∀ xs ∈ hidden d,
            (seeded d t.challenge t.trailer t.fills xs).output.length = d.n ∧
            (idealView d t).trace.length ≤ d.q ∧ ((idealView d t).trace.map cost).sum ≤ d.budget ∧
            (realView d t xs).trace.length ≤ d.q ∧ ((realView d t xs).trace.map cost).sum ≤ d.budget ∧
            (exceptional d t xs = false → realView d t xs = idealView d t)) ∧
        gap (tapes d coins) (hidden d) (real d) (ideal d) * population d.p ≤
          ((tapes d coins).length * (hidden d).length) * min (population d.p) (loss d)) := by
  refine ⟨population_bits, pairs_twice, example_admitted, retained, same_stream, ?_⟩
  intro d hd
  refine ⟨?_, block_size d, named_uniform d, challenge_uniform d, hidden_size d, small_loss d hd, ?_⟩
  · intro x hx
    exact ⟨start_candidate d x hx, stream_candidate d x hx, fun b r => digest_candidate d x b r hx⟩
  · intro coins hc
    refine ⟨mass_pos d coins hc, ideal_hits _ _ _, ?_, advantage_bound d coins⟩
    intro t ht
    refine ⟨exceptional_count d coins t ht, ?_⟩
    intro xs hx
    obtain ⟨size, qi, bi, qr, br⟩ := view_limits d coins t ht xs hx
    exact ⟨size, qi, bi, qr, br, views_equal d t xs hx⟩

end QRCS.SCB
