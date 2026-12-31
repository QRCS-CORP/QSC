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

import CtrRcs
import CtrExamples

/-! QSA-LEAN-03. RCS-03, exact authenticated counter-mode functionality. -/

set_option autoImplicit false
namespace QRCS.RCS
open Model Derivation Counter

/-- Per-call validation and the byte-level pad agree with their arithmetic
specifications. Matching peers consume the same consecutive counter values
and recover all payloads, for all four profiles and either storage layout. -/
theorem counterStream :
    (∀ n : Nat, charge n = (n + 31) / 32) ∧
    (∀ e : Env, stateOK e ↔ e.fields = expected (selected e) e.vector) ∧
    (∀ xs : List Byte, little xs.length (decode xs) = xs) ∧
    (∀ xs : List Byte, ∀ count : Nat, xs.length = 32 → count < 2^64 →
      (limbGuard xs count ↔ decode xs + count < 2^256)) ∧
    (∀ v n i : Nat, n ≤ 2^64 - 1 - v % 2^64 → i ≤ n →
      (v + i) / 2^64 = v / 2^64 ∧ (v + i) % 2^64 = v % 2^64 + i) ∧
    (∀ t n : Nat, (t + 1 ≤ 2^64 - 1 - 32 - 8 ∧ n ≤ 2^64 - 1 - 32 - 8 - (t + 1)) ↔
      t + n ≤ 2^64 - 42) ∧
    (∀ p : Profile, ∀ h : Host, ∀ a : Request,
      (a.n ≤ sizeMax h ∧ (a.checkpoint = false ∨ a.n ≤ sizeMax h - tagBytes p)) ↔
      space p a ≤ sizeMax h) ∧
    (∀ e : Env, ∀ c : Cursor, ∀ a : Request, c.nonce < 2^256 →
      (check e c a = true ↔ Permitted e c a) ∧
      (check e c a = false ↔ e.fields ≠ expected (selected e) e.vector ∨
        rate (selected e) ≤ a.position ∨ 2^64 - 42 < c.total + a.n ∨
        sizeMax e.host < space (selected e) a ∨ 2^256 ≤ c.nonce + charge a.n)) ∧
    (∀ e : Env, ∀ c : Cursor, ∀ f : Bool, ∀ pos : Nat, c.nonce < 2^256 →
      (check e c ⟨0, f, pos⟩ = true ↔
        stateOK e ∧ pos < rate (selected e) ∧ c.total ≤ 2^64 - 42)) ∧
    (∀ P : Nat → Block, ∀ start n : Nat, (draw P start n).data.length = n ∧
      (draw P start n).trace = List.range' start (charge n) ∧
      (draw P start n).trace.length = charge n ∧ (draw P start n).next = start + charge n) ∧
    (∀ p : Profile, ∀ s : Stream, ∀ vec : Bool, ∀ start n i : Nat, i < n →
      (draw (pad p s vec) start n).data[i]? =
        some (encryptBlock p (scalarKeys p s) (counterBlock (start + i / 32)) ⟨i % 32, by omega⟩)) ∧
    (∀ e : Env, ∀ P : Nat → Block, ∀ c : Cursor, ∀ xs : List Chunk, c.nonce < 2^256 →
      (execute e P c xs ≠ none ↔ Admitted e c xs)) ∧
    (∀ e : Env, ∀ c : Cursor, ∀ xs : List Chunk, c.nonce < 2^256 → c.total ≤ 2^64 - 42 →
      Admitted e c xs →
        c.nonce + consumed xs < 2^256 ∧ c.total + payload xs ≤ 2^64 - 42 ∧
        ticks (little 32 c.nonce) (consumed xs) = little 32 (c.nonce + consumed xs) ∧
        decode (suffix ⟨c.nonce + consumed xs, c.total + payload xs⟩) = c.total + payload xs + 41 ∧
        (List.range' c.nonce (consumed xs)).Nodup ∧
        ∀ k ∈ List.range' c.nonce (consumed xs), c.nonce ≤ k ∧ k < c.nonce + consumed xs ∧
          decode (List.ofFn (counterBlock k)) = k ∧
          increment (List.ofFn (counterBlock k)) = List.ofFn (counterBlock (k + 1))) ∧
    (∀ p : Profile, ∀ s : Stream, ∀ u v : Bool, pad p s u = pad p s v) ∧
    (∀ p : Profile, ∀ s : Stream, ∀ h g : Host, ∀ u v : Bool, ∀ c : Cursor, ∀ xs : List Chunk,
      c.nonce < 2^256 → Admitted (initialized h p u) c xs → Admitted (initialized g p v) c xs →
        ∃ out : List Chunk, out.map request = xs.map request ∧
          execute (initialized h p u) (pad p s u) c xs =
            some ⟨out, List.range' c.nonce (consumed xs),
              ⟨c.nonce + consumed xs, c.total + payload xs⟩⟩ ∧
          execute (initialized g p v) (pad p s v) c out =
            some ⟨xs, List.range' c.nonce (consumed xs),
              ⟨c.nonce + consumed xs, c.total + payload xs⟩⟩) ∧
    (∀ h : Host, ∀ p : Profile, ∀ vec : Bool,
      Admitted (initialized h p vec) ⟨2^64 - 1, 0⟩ (sample p) ∧
      consumed (sample p) = 5 ∧ payload (sample p) = 97) ∧
    (∀ h : Host, ∀ p : Profile, ∀ vec : Bool,
      check (initialized h p vec) ⟨2^256 - 1, 2^64 - 42⟩ ⟨0, true, 0⟩ = true ∧
      check (initialized h p vec) ⟨2^256 - 1, 0⟩ ⟨1, false, 0⟩ = false ∧
      check (initialized h p vec) ⟨2^256 - 2, 0⟩ ⟨32, true, 0⟩ = true ∧
      check (initialized h p vec) ⟨2^256 - 2, 0⟩ ⟨33, false, 0⟩ = false ∧
      check (initialized h p vec) ⟨0, 2^64 - 42⟩ ⟨1, false, 0⟩ = false ∧
      check (initialized h p vec) ⟨0, 0⟩ ⟨0, false, rate p⟩ = false ∧
      space p ⟨sizeMax h - tagBytes p, true, 0⟩ = sizeMax h ∧
      sizeMax h < space p ⟨sizeMax h - tagBytes p + 1, true, 0⟩ ∧
      space p ⟨sizeMax h, false, 0⟩ = sizeMax h) := by
  exact ⟨charge_ceil, state_iff, little_decode, guard_serialized, low_lane, suffix_iff, space_iff,
    fun e c a hv => ⟨check_iff e c a hv, rejection_iff e c a hv⟩, empty_iff, draw_spec,
    rcs_byte, admitted_iff, finish_exact, pad_agreement, peer_recovery, sample_ok, limits⟩

end QRCS.RCS
