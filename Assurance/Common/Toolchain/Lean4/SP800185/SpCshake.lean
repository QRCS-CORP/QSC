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

import SpEncoding
import KeccakModes
import Profile

/-!
QSA-LEAN-11. Byte-aligned SP 800-185 cSHAKE with the existing SCB call
sequence, the SHAKE fallback and the QSA-LEAN-10 permutation.
-/

set_option autoImplicit false
namespace QRCS.SP800185
open QRCS.SCB QRCS.Keccak

/-- Either both fields are empty or the customization header is present. -/
def plain (name custom : Bytes) : Bool := name.isEmpty && custom.isEmpty

/-- The two encoded strings are aligned together to a whole number of blocks. -/
def header (r : Nat) (name custom : Bytes) : Bytes :=
  bytepad r (encodeString name ++ encodeString custom)

/-- Exact byte transcript, including the delimited suffix and final padding. -/
def csInput (r : Nat) (x name custom : Bytes) : Bytes :=
  if plain name custom then finish r 0x1f x
  else header r name custom ++ finish r 0x04 x

/-- Concrete byte API. The requested length controls the reader alone. -/
def cshake (p : XofMode) (x name custom : Bytes) (n : Nat) : Bytes :=
  withPermutation fun K =>
    squeeze (K 24) (xofRate p) (beginXof K (xofRate p) x name custom).lanes n

theorem rate_pos (p : XofMode) : 0 < xofRate p := by cases p <;> decide
theorem rate_bound (p : XofMode) : xofRate p ≤ 200 := by cases p <;> decide

/-- A completed aligned input leaves the partial rate buffer empty. -/
theorem empty_after (K : QRCS.SCB.Keccak) (r : Nat) (hr : 0 < r)
    (x : Bytes) (h : x.length % r = 0) : (feed K r fresh x).pending = [] := by
  rw [← List.length_eq_zero_iff, feed_position K r hr fresh hr]
  simpa only [fresh, List.length_nil, Nat.zero_add] using h

theorem header_mod (r : Nat) (hr : 0 < r) (name custom : Bytes) :
    (header r name custom).length % r = 0 :=
  (align_spec r hr (leftEncode r ++ (encodeString name ++ encodeString custom))).1

/-- Five operational updates and a partial-block flush implement bytepad. -/
theorem custom_eq (K : QRCS.SCB.Keccak) (r : Nat) (hr : 0 < r) (name custom : Bytes) :
    absorbCustom K r name custom = feed K r fresh (header r name custom) := by
  unfold absorbCustom
  simp only [← feed_append]
  rw [flush_spec K r hr]
  simp only [header, bytepad, encodeString, List.append_assoc]

theorem named_eq (K : QRCS.SCB.Keccak) (r : Nat) (hr : 0 < r)
    (x name custom : Bytes) (h : plain name custom = false) :
    beginXof K r x name custom =
      feed K r fresh (finish r 0x04 (header r name custom ++ x)) := by
  unfold plain at h
  simp only [beginXof, h, Bool.false_eq_true, ↓reduceIte, custom_eq K r hr,
    ← feed_append, seal_feed K r hr 0x04 (by decide)]

/-- Both branches of initialization, literal custom framing, and a clean buffer. -/
theorem initialization :
    ∀ (K : QRCS.SCB.Keccak) (r : Nat) (x name custom : Bytes), 0 < r →
      (plain name custom = true ↔ name = [] ∧ custom = []) ∧
      absorbCustom K r name custom = feed K r fresh (header r name custom) ∧
      (absorbCustom K r name custom).pending = [] ∧
      beginXof K r x name custom = feed K r fresh (csInput r x name custom) ∧
      (beginXof K r x name custom).pending = [] := by
  intro K r x name custom hr
  have hp : plain name custom = true ↔ name = [] ∧ custom = [] := by
    cases name <;> cases custom <;> simp [plain]
  have hc := custom_eq K r hr name custom
  refine ⟨hp, hc, ?_, ?_⟩
  · rw [hc]
    exact empty_after K r hr _ (header_mod r hr name custom)
  · cases h : plain name custom with
    | true =>
      obtain ⟨rfl, rfl⟩ := hp.mp h
      refine ⟨plain_trace K r hr x, ?_⟩
      exact sealed_empty K r hr 0x1f (by decide) x
    | false =>
      rw [named_eq K r hr x name custom h]
      refine ⟨?_, empty_after K r hr _ (finish_spec r hr 0x04 (by decide) _).2.1⟩
      rw [csInput, h, ite_eq_right (by decide : ¬ (false = true))]
      unfold header bytepad
      rw [finish_align r hr]

/-- Concrete cSHAKE specializes to SHAKE with both fields empty. Every
other pair uses suffix 0x04 and the header. The SCB name is bound explicitly. -/
theorem specialization :
    ∀ (p : XofMode) (x name custom : Bytes) (n : Nat),
      cshake p x [] [] n = shake p x n ∧
      (plain name custom = false →
        cshake p x name custom n =
          sponge fixed (xofRate p) 0x04 (header (xofRate p) name custom ++ x) n) ∧
      cshake p x scbName custom n =
        squeeze keccakF (xofRate p)
          (feed fixed (xofRate p) fresh (initBytes (xofRate p) x custom)).lanes n := by
  intro p x name custom n
  refine ⟨?_, ?_, ?_⟩
  · rw [cshake, shake, observe_eq, observe_eq, plain_trace fixed _ (rate_pos p), sponge]
  · intro h
    rw [cshake, observe_eq, named_eq fixed _ (rate_pos p) x name custom h, sponge]
  · rw [cshake, observe_eq, named_trace fixed _ (rate_pos p)]
    rfl

/-- Arbitrary byte requests address one output stream for every choice of fields. -/
theorem csOutput :
    ∀ (p : XofMode) (x name custom : Bytes) (m n : Nat),
      (cshake p x name custom n).length = n ∧
      (m ≤ n → (cshake p x name custom n).take m = cshake p x name custom m) ∧
      (n ≤ xofRate p → cshake p x name custom n =
        firstBytes fixed (xofRate p) n (csInput (xofRate p) x name custom)) := by
  intro p x name custom m n
  let s := (beginXof fixed (xofRate p) x name custom).lanes
  have hr := rate_pos p
  have hu := rate_bound p
  refine ⟨squeeze_length (fixed 24) _ s n hr hu, squeeze_prefix (fixed 24) _ s m n hr hu, ?_⟩
  intro hn
  have he := (initialization fixed _ x name custom hr).2.2.2.1
  rw [cshake, observe_eq, he, squeeze_first _ _ _ _ hn, firstBytes, firstBlock,
    List.take_take, Nat.min_eq_left hn]

end QRCS.SP800185
