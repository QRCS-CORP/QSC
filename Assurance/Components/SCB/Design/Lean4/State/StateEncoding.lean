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

import StateOps

/-! QSA-LEAN-02. SCB-01 covers both seed widths and both size_t widths. -/

set_option autoImplicit false
namespace QRCS.SCB

/-- The accepted state and every subsequent positive update agree with
the exact named initialization and SHA3 transcripts for any fixed Keccak
operation. Invalid initialization clears the state and rejected updates
preserve it on the modeled guarded path. -/
theorem stateEncoding :
    (width .p256 = 32 ∧ rate .p256 = 136 ∧ leftEncode 136 = [1, 136]) ∧
    (width .p512 = 64 ∧ rate .p512 = 72 ∧ leftEncode 72 = [1, 72]) ∧
    scbName = [0x53, 0x43, 0x42, 0x20, 0x76, 0x31, 0x2e, 0x64] ∧
    leftEncode (scbName.length * 8) = [1, 64] ∧ leftEncode 0 = [1, 0] ∧
    (∀ n : Nat, n < 2^64 →
      ∃ (k : Octet) (ds : Bytes), leftEncode n = k :: ds ∧ k.val = ds.length ∧
        1 ≤ k.val ∧ k.val ≤ 8 ∧ readBE ds = n ∧ n < 256^k.val ∧
        (∀ w : Nat, 0 < w → n < 256^w → k.val ≤ w)) ∧
    (∀ r : Nat, 0 < r → ∀ x : Bytes,
      (align r x).length % r = 0 ∧ x.length ≤ (align r x).length ∧
      (align r x).length < x.length + r ∧
      align r x = x ++ List.replicate ((align r x).length - x.length) 0) ∧
    (∀ r : Nat, 0 < r → ∀ dom : Octet, dom.val < 128 → ∀ x : Bytes,
      (finish r dom x).length = (x.length / r + 1) * r ∧
      (finish r dom x).length % r = 0 ∧
      finish r dom x = x ++ (if x.length % r + 1 = r then [dom + 128]
        else [dom] ++ List.replicate (r - x.length % r - 2) 0 ++ [128])) ∧
    (∀ p : Profile, 0 < rate p ∧ rate p ≤ 200 ∧ width p < rate p ∧
      width p ≤ 64 ∧ (200 - rate p) / 2 = width p) ∧
    (∀ n : Nat, ∀ p : Profile, choose n = some p ↔ n = width p) ∧
    (∀ w : Host, ∀ n : Nat, n ≤ limit w / 8 ↔ n * 8 ≤ limit w) ∧
    (∀ w : Host, ∀ seed info : Span, ∀ c m : Nat, ∀ p : Profile,
      selectProfile w seed info c m = some p ↔
        seed.len = width p ∧ permitted w seed info c m) ∧
    (∀ K : Keccak, ∀ p : Profile, ∀ seed info key : Bytes,
      let r := rate p
      beginXof K r seed scbName info =
        feed K r fresh (align r (headerBytes r info) ++ finish r 0x04 seed) ∧
      beginXof K r key [] [] = feed K r fresh (finish r 0x1f key) ∧
      updateHash K r key seed = feed K r fresh (finish r 0x06 (key ++ seed)) ∧
      (beginXof K r seed scbName info).pending = [] ∧
      (beginXof K r key [] []).pending = [] ∧ (updateHash K r key seed).pending = []) ∧
    (∀ K : Keccak, ∀ w : Host, ∀ seed info : Span, ∀ c m : Nat, ∀ p : Profile,
      selectProfile w seed info c m = some p →
      let s := initState K w seed info c m
      seed.data.length = width p ∧ info.data.length = info.len ∧
      info.data.length * 8 ≤ limit w ∧ info.data.length * 8 < 2^64 ∧
      live s p ∧ s.cpu = c ∧ s.memory = m ∧ s.klen = seed.len ∧
      s.key = firstBytes K (rate p) (width p)
        (align (rate p) (headerBytes (rate p) info.data) ++ finish (rate p) 0x04 seed.data) ∧
      s.cache.drop s.klen = List.replicate (64 - width p) 0) ∧
    (∀ K : Keccak, ∀ w : Host, ∀ seed info : Span, ∀ c m : Nat,
      selectProfile w seed info c m = none → initState K w seed info c m = cleared) ∧
    (∀ s : State, ∀ p : Profile, live s p → s.key.length = width p) ∧
    (∀ K : Keccak, ∀ w : Host, ∀ s : State, ∀ x : Span, ∀ p : Profile,
      live s p → readable x → 0 < x.len → x.len ≤ limit w →
      let t := update K w s x
      live t p ∧ t.cpu = s.cpu ∧ t.memory = s.memory ∧ t.klen = s.klen ∧
      t.spongeRate = s.spongeRate ∧
      t.key = firstBytes K (rate p) (width p) (finish (rate p) 0x06 (s.key ++ x.data)) ∧
      t.cache.drop t.klen = s.cache.drop s.klen) ∧
    (∀ K : Keccak, ∀ w : Host, ∀ s : State, ∀ x : Span,
      ¬ canUpdate w s x → update K w s x = s) := by
  refine ⟨⟨rfl, rfl, rfl⟩, ⟨rfl, rfl, rfl⟩, rfl, rfl, rfl, left_spec, align_spec,
    finish_spec, sizes, choose_iff, info_guard, selected, ?_, ?_, ?_, key_length,
    update_spec, ?_⟩
  · intro K p seed info key
    have hr := (sizes p).1
    exact ⟨named_trace K _ hr seed info, plain_trace K _ hr key,
      update_trace K _ hr key seed, complete_traces K _ hr seed info key⟩
  · intro K w seed info c m p hs
    obtain ⟨hlen, hseed, hinfo, hmax, _⟩ := (selected w seed info c m p).mp hs
    have hb := bit_count w info hinfo hmax
    exact ⟨(read_length seed hseed).trans hlen, read_length info hinfo, hb.1, hb.2,
      init_spec K w seed info c m p hs⟩
  · intro K w seed info c m bad
    rw [initState, bad]
  · intro K w s x bad
    rw [update, ite_eq_right bad]

end QRCS.SCB
