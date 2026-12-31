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

import CtrHistory
import RcsSchedule
import KeySchedule

/-! RCS-03. Generate each pad using the RCS-01 block transform and the RCS-02 key bytes. -/

set_option autoImplicit false
namespace QRCS.RCS.Counter
open QRCS.RCS.Model QRCS.RCS.Derivation

/-- One encryption of the complete little-endian pre-increment nonce. -/
def pad (p : Profile) (s : Stream) (vec : Bool) (v : Nat) : Block :=
  encryptBlock p (if vec then vectorKeys p s else scalarKeys p s) (counterBlock v)

theorem key_agreement (p : Profile) (s : Stream) :
    vectorKeys p s = scalarKeys p s := by
  funext i j
  obtain ⟨_, a, b⟩ := round_read p s i j
  exact b.trans a.symm

/-- Both layouts deliver the same pad for every block, length and tail. -/
theorem pad_agreement (p : Profile) (s : Stream) (u v : Bool) :
    pad p s u = pad p s v := by
  funext i
  simp [pad, key_agreement]

theorem rcs_byte (p : Profile) (s : Stream) (vec : Bool) (start n i : Nat) (hi : i < n) :
    (draw (pad p s vec) start n).data[i]? =
      some (encryptBlock p (scalarKeys p s) (counterBlock (start + i / 32)) ⟨i % 32, by omega⟩) := by
  rw [pad_byte _ _ _ _ hi, pad_agreement p s vec false]
  rfl

/-- Exact forward and reverse executions with matching requests. Hardware
layout and host width may differ, provided the schedule fits each peer. -/
theorem peer_recovery (p : Profile) (s : Stream) (h g : Host) (u v : Bool)
    (c : Cursor) (xs : List Chunk) (hv : c.nonce < 2^256)
    (ok : Admitted (initialized h p u) c xs) (peer : Admitted (initialized g p v) c xs) :
    ∃ out : List Chunk, out.map request = xs.map request ∧
      execute (initialized h p u) (pad p s u) c xs =
        some ⟨out, List.range' c.nonce (consumed xs),
          ⟨c.nonce + consumed xs, c.total + payload xs⟩⟩ ∧
      execute (initialized g p v) (pad p s v) c out =
        some ⟨xs, List.range' c.nonce (consumed xs),
          ⟨c.nonce + consumed xs, c.total + payload xs⟩⟩ := by
  obtain ⟨out, shape, enc, dec⟩ := execute_exact _ (pad p s u) c xs hv ok
  refine ⟨out, shape, enc, ?_⟩
  rw [pad_agreement p s v u]
  exact transfer _ _ _ _ _ _ hv dec (shape_transfer _ _ _ _ shape peer)

/-- Across an admitted history, the exact serialized counter can be obtained
by executing the byte increment once per generated block. -/
theorem finish_exact (e : Env) (c : Cursor) (xs : List Chunk) (hv : c.nonce < 2^256)
    (ht : c.total ≤ 2^64 - 42) (ok : Admitted e c xs) :
    c.nonce + consumed xs < 2^256 ∧ c.total + payload xs ≤ 2^64 - 42 ∧
    ticks (little 32 c.nonce) (consumed xs) = little 32 (c.nonce + consumed xs) ∧
    decode (suffix ⟨c.nonce + consumed xs, c.total + payload xs⟩) = c.total + payload xs + 41 ∧
    (List.range' c.nonce (consumed xs)).Nodup ∧
    ∀ k ∈ List.range' c.nonce (consumed xs), c.nonce ≤ k ∧ k < c.nonce + consumed xs ∧
      decode (List.ofFn (counterBlock k)) = k ∧
      increment (List.ofFn (counterBlock k)) = List.ofFn (counterBlock (k + 1)) := by
  obtain ⟨bound, size⟩ := schedule_bounds e c xs hv ht ok
  exact ⟨bound, size, ticks_exact _ _ bound,
    (suffix_exact ⟨_, _⟩ size).2, trace_safe _ _ bound⟩

end QRCS.RCS.Counter
