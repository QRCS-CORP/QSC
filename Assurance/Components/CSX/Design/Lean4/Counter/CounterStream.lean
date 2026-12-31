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

import CtrExamples

/-! QSA-LEAN-04. CSX-03, exact preflight, counter consumption and matching XOR. -/
set_option autoImplicit false
namespace QRCS.CSX
open Counter

/-- Both profiles, 32-bit and 64-bit hosts, all admitted schedules and both checkpoint flags. -/
theorem counterStream :
    (∀ n : Nat, charge n = (n + 127) / 128) ∧
    (∀ (h : Host) (n : Nat), n ≤ sizeMax h → charge n < 2^64) ∧
    (∀ t n : Nat, n < 2^64 - 1 - t ↔ t + n < 2^64 - 1) ∧
    (∀ (h : Host) (a : Request),
      (a.n ≤ sizeMax h ∧ (a.checkpoint = false ∨ a.n ≤ sizeMax h - 64)) ↔
        space a ≤ sizeMax h) ∧
    (∀ v k : Nat, v < 2^128 → k < 2^64 →
      ((v / 2^64 ≠ 2^64 - 1 ∨ k ≤ 2^64 - 1 - v % 2^64) ↔ v + k < 2^128)) ∧
    (∀ (h : Host) (c : Cursor) (a : Request), c.nonce < 2^128 →
      (check h c a = true ↔ Permitted h c a) ∧
      (check h c a = false ↔ a.n = 0 ∨ 72 ≤ a.position ∨ 2^64 - 1 ≤ c.total + a.n ∨
        sizeMax h < space a ∨ 2^128 ≤ c.nonce + charge a.n)) ∧
    (∀ (h : Host) (c : Cursor) (f : Bool) (pos : Nat), check h c ⟨0, f, pos⟩ = false) ∧
    (∀ (h : Host) (P : Nat → Block) (c : Cursor) (x : Chunk), c.nonce < 2^128 →
      (attempt h P c x = (false, ⟨[], [], c⟩) ↔ ¬Permitted h c (request x))) ∧
    (∀ v : Nat, v < 2^128 → value (split128 v) = v) ∧
    (∀ c : Limbs, split128 (value c) = c) ∧
    (∀ v : Nat, v + 1 < 2^128 → step (split128 v) = split128 (v + 1)) ∧
    (∀ v k : Nat, k < 2^64 → v + k < 2^128 → addLane (split128 v) k = split128 (v + k)) ∧
    (∀ (c : Limbs) (k : Nat), biasedLane c k = addLane c k) ∧
    (∀ v n w : Nat, (w = 2 ∨ w = 4 ∨ w = 8) → v + charge n < 2^128 →
      let groups := n / (128 * w)
      let rest := n % (128 * w)
      charge n = groups * w + charge rest ∧
      (∀ i, i < w → ∀ j, j < groups →
        laneAt v w i j = split128 (v + j*w + i)) ∧
      laneAt v w 0 groups = split128 (v + groups*w) ∧
      ticks (laneAt v w 0 groups) (charge rest) = split128 (v + charge n)) ∧
    (∀ (P : Nat → Block) (v n : Nat), (draw P v n).data.length = n ∧
      (draw P v n).trace = List.range' v (charge n) ∧
      (draw P v n).trace.length = charge n ∧ (draw P v n).next = v + charge n) ∧
    (∀ (s : Pinned.Octets) (v : Nat), inputState s v 12 = BitVec.ofNat 64 v ∧
      inputState s v 13 = BitVec.ofNat 64 (v / 2^64)) ∧
    (∀ (s : Pinned.Octets) (v u : Nat) (i : Fin 16), i.val ≠ 12 → i.val ≠ 13 →
      inputState s v i = inputState s u i) ∧
    (∀ (p : Pinned.Profile) (s : Pinned.Octets) (start n i : Nat), i < n →
      (draw (pad p s) start n).data[i]? =
        (Pinned.outputBlock p (inputState s (start + i / 128)))[i % 128]?) ∧
    (∀ (P : Nat → Block) (v : Nat) (xs : List Byte), crypt P v (crypt P v xs) = xs) ∧
    (∀ (h : Host) (P : Nat → Block) (c : Cursor) (xs : List Chunk), c.nonce < 2^128 →
      (execute h P c xs ≠ none ↔ Admitted h c xs)) ∧
    (∀ (h : Host) (s : Pinned.Octets) (c : Cursor) (xs : List Chunk),
      c.nonce < 2^128 → c.total < 2^64 - 1 → Admitted h c xs →
      c.nonce + consumed xs < 2^128 ∧ c.total + payload xs < 2^64 - 1 ∧
      ticks (split128 c.nonce) (consumed xs) = split128 (c.nonce + consumed xs) ∧
      (List.range' c.nonce (consumed xs)).Nodup ∧
      ∀ k ∈ List.range' c.nonce (consumed xs), c.nonce ≤ k ∧ k < c.nonce + consumed xs ∧
        value ⟨inputState s k 12, inputState s k 13⟩ = k ∧
        step ⟨inputState s k 12, inputState s k 13⟩ = split128 (k + 1)) ∧
    (∀ (p : Pinned.Profile) (s : Pinned.Octets) (h g : Host) (c : Cursor) (xs : List Chunk),
      c.nonce < 2^128 → Admitted h c xs → Admitted g c xs →
      ∃ out : List Chunk, out.map request = xs.map request ∧
        execute h (pad p s) c xs = some ⟨out, List.range' c.nonce (consumed xs),
          ⟨c.nonce + consumed xs, c.total + payload xs⟩⟩ ∧
        execute g (pad p s) c out = some ⟨xs, List.range' c.nonce (consumed xs),
          ⟨c.nonce + consumed xs, c.total + payload xs⟩⟩) ∧
    (∀ h : Host, Admitted h initial sample ∧ consumed sample = 5 ∧ payload sample = 385 ∧
      ticks (split128 initial.nonce) 5 = ⟨4, 1⟩) ∧
    (∀ (s : Pinned.Octets) (h g : Host),
      ∃ out : List Chunk, out.map request = sample.map request ∧
        execute h (pad .csx20 s) initial sample = some ⟨out, List.range' (2^64-1) 5, ⟨2^64+4, 385⟩⟩ ∧
        execute g (pad .csx20 s) initial out = some ⟨sample, List.range' (2^64-1) 5, ⟨2^64+4, 385⟩⟩) ∧
    (∀ (s : Pinned.Octets) (h g : Host),
      ∃ out : List Chunk, out.map request = sample.map request ∧
        execute h (pad .csx40 s) initial sample = some ⟨out, List.range' (2^64-1) 5, ⟨2^64+4, 385⟩⟩ ∧
        execute g (pad .csx40 s) initial out = some ⟨sample, List.range' (2^64-1) 5, ⟨2^64+4, 385⟩⟩) ∧
    (∀ h : Host, space ⟨sizeMax h - 64, true, 0⟩ = sizeMax h ∧
      sizeMax h < space ⟨sizeMax h - 64 + 1, true, 0⟩ ∧ space ⟨sizeMax h, false, 0⟩ = sizeMax h) ∧
    (∀ h : Host,
      check h ⟨0, 0⟩ ⟨0, true, 0⟩ = false ∧
      check h ⟨0, 0⟩ ⟨0, false, 0⟩ = false ∧
      check h ⟨2^128 - 1, 0⟩ ⟨1, false, 0⟩ = false ∧
      check h ⟨2^128 - 2, 0⟩ ⟨128, true, 71⟩ = true ∧
      check h ⟨2^128 - 2, 0⟩ ⟨129, false, 0⟩ = false ∧
      check h ⟨0, 2^64 - 3⟩ ⟨1, true, 71⟩ = true ∧
      check h ⟨0, 2^64 - 2⟩ ⟨1, false, 0⟩ = false ∧
      check h ⟨0, 2^64 - 1⟩ ⟨1, false, 0⟩ = false ∧
      check h ⟨0, 0⟩ ⟨1, true, 72⟩ = false ∧
      check h ⟨0, 0⟩ ⟨sizeMax h - 64, true, 0⟩ = true ∧
      check h ⟨0, 0⟩ ⟨sizeMax h - 63, true, 0⟩ = false ∧
      check h ⟨0, 0⟩ ⟨sizeMax h - 63, false, 0⟩ = true) ∧
    ([0, 1, 127, 128, 129].map charge = [0, 1, 1, 1, 2] ∧
      charge 1 + charge 1 = 2 ∧ charge 2 = 1 ∧ charge 1 + charge 127 = 2 ∧ charge 128 = 1) := by
  exact ⟨charge_ceil, charge_fits, byte_limit, space_iff, guard_blocks,
    fun h c a v => ⟨check_iff h c a v, rejection_iff h c a v⟩, empty_rejected, rejection,
    value_split, split_value, step_exact, addLane_exact, biased_exact, batches, draw_spec,
    input_exact, noncounter, csx_byte, crypt_twice, admitted_iff, finish_exact, peer_recovery,
    sample_ok, sample_run .csx20, sample_run .csx40, tag_edges, limits, charge_examples⟩

end QRCS.CSX
