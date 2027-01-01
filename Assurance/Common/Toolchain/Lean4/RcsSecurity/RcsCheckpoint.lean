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

import RcsSlices

/-!
QSA-LEAN-15. Compare the two tag models on their common first
checkpoint, starting from the actual KMAC slice of the derived keys.
-/

set_option autoImplicit false
set_option exponentiation.threshold 2048
set_option maxHeartbeats 1400000
namespace QRCS.RcsSecurity
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
open QRCS.Integration QRCS.Keccak QRCS.SP800185
open QRCS.RCS
noncomputable section

private theorem firstFrames (K : QRCS.SCB.Keccak) (p : Profile) (s : QRCS.SCB.Sponge)
    (c : Cursor) (aad : List Bytes) (x : Bytes) :
    replayBytes K p c s (aad.map Event.aad ++ [Event.chunk x true]) =
      endState K p (QRCS.SCB.feed K (rate p) s
        (wire (transcript c (aad.map Event.aad ++ [Event.chunk x true])))) := by
  induction aad generalizing s with
  | nil =>
    simp only [List.map_nil, List.nil_append, replayBytes, finalCall, ↓reduceIte, transcript,
      List.append_nil]
  | cons a rest ih =>
    simp only [List.map_cons, List.cons_append, replayBytes, finalCall, Bool.false_eq_true, ↓reduceIte, stepCursor,
      transcript, wire_cat, QRCS.SCB.feed_append]
    exact ih _

/-- With the same master, profile and transition, the first complete
history and the corresponding fresh input supply identical tag bytes.
Neither finite address may use a fallback location. -/
theorem firstCheckpoint :
    ∀ (K : QRCS.SCB.Keccak) (p : Profile) (d : Domain) (m : Master p)
      (h : Header) (x : Bytes) (L : Nat) (i : Online.Node L),
      volume h x.length ≤ L → i.val = ⟨h.nonce, events h x⟩ →
      wire (List.ofFn (tagOracle p (family K) (joint p (family K) d m).2 (location L h x))) =
        wire (List.ofFn (Online.chainTag p (family K) (selectKeys p (material K p d m)).2 i)) := by
  intro K p d m h x L i cap hi
  let k := (selectKeys p (material K p d m)).2
  have e := (historyLaw K p k ⟨h.nonce, events h x⟩).2.2.2 L i hi
  have row : raw (location L h x) = encoded h x :=
    address_exact _ _ (by rw [encoded_length]; exact cap)
  have eq := (macStreaming K (rate p) (wire (List.ofFn k)) (wire (encoded h x)) []
    [wire (encoded h x)] (tagBytes p * 8) (profile_bounds p).1 (by rw [List.flatten_singleton])).1
  rw [(materialLaw K p d m).1, freshLaw, row, e, ← eq]
  unfold historyBytes events
  rw [firstFrames]
  rfl

end
end QRCS.RcsSecurity
