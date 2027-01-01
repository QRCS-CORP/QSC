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

import SpCshake

/-!
QSA-LEAN-11. The fixed-output and XOF forms share a key preamble.
The requested byte count is multiplied by eight only for fixed-output KMAC.
-/

set_option autoImplicit false
namespace QRCS.SP800185
open QRCS.SCB QRCS.Keccak

/-- ASCII KMAC with no trailing C terminator. -/
def kmacName : Bytes := [0x4b, 0x4d, 0x41, 0x43]

/-- The key is byte-padded independently of the function and customization strings. -/
def keyBlock (r : Nat) (key : Bytes) : Bytes := bytepad r (encodeString key)

/-- Message passed to the named cSHAKE invocation. The trailer value is in bits. -/
def macBody (r : Nat) (key x : Bytes) (bits : Nat) : Bytes :=
  keyBlock r key ++ x ++ rightEncode bits

/-- KMAC fixes the byte count in the absorbed transcript. -/
def kmac (p : XofMode) (key x custom : Bytes) (n : Nat) : Bytes :=
  cshake p (macBody (xofRate p) key x (n * 8)) kmacName custom n

/-- KMACXOF fixes the trailer at zero for every output request. -/
def kmacXof (p : XofMode) (key x custom : Bytes) (n : Nat) : Bytes :=
  cshake p (macBody (xofRate p) key x 0) kmacName custom n

/-- Operational initialization using the same separate updates as QSC. -/
def setup (K : QRCS.SCB.Keccak) (r : Nat) (key custom : Bytes) : Sponge :=
  let s := absorbCustom K r kmacName custom
  let s := feed K r s (leftEncode r)
  let s := feed K r s (leftEncode (key.length * 8))
  flushCustom K r (feed K r s key)

/-- Process the chunks, then the trailer, then the delimited suffix. -/
def macEnd (K : QRCS.SCB.Keccak) (r : Nat) (key custom : Bytes)
    (parts : List Bytes) (bits : Nat) : Sponge :=
  let s := parts.foldl (feed K r) (setup K r key custom)
  finalizeBytes K r 0x04 (feed K r s (rightEncode bits))

/-- An aligned prefix does not change how the following field is zero-filled. -/
private theorem align_after (r : Nat) (a b : Bytes) (ha : a.length % r = 0) :
    align r (a ++ b) = a ++ align r b := by
  have remEq : (a ++ b).length % r = b.length % r := by
    rw [List.length_append, Nat.add_mod, ha, Nat.zero_add, Nat.mod_mod]
  rw [align, align, remEq]
  split
  · rfl
  · exact List.append_assoc _ _ _

private theorem setup_eq (K : QRCS.SCB.Keccak) (r : Nat) (hr : 0 < r) (key custom : Bytes) :
    setup K r key custom =
      feed K r fresh (header r kmacName custom ++ keyBlock r key) := by
  unfold setup
  simp only [custom_eq K r hr, ← feed_append]
  rw [flush_spec K r hr]
  simp only [List.append_assoc, align_after r _
    (leftEncode r ++ (leftEncode (key.length * 8) ++ key)) (header_mod r hr kmacName custom),
    keyBlock, bytepad, encodeString]

/-- The header and key occupy whole blocks separately. No key octets are
left pending when an empty or nonempty message begins. -/
theorem keySetup :
    ∀ (K : QRCS.SCB.Keccak) (r : Nat) (key custom : Bytes), 0 < r →
      header r kmacName custom = bytepad r (encodeString [75, 77, 65, 67] ++ encodeString custom) ∧
      (header r kmacName custom).length % r = 0 ∧
      (keyBlock r key).length % r = 0 ∧
      setup K r key custom = feed K r fresh (header r kmacName custom ++ keyBlock r key) ∧
      (setup K r key custom).pending = [] := by
  intro K r key custom hr
  have hh := header_mod r hr kmacName custom
  have hk : (keyBlock r key).length % r = 0 := (bytePadding r (encodeString key) hr).1
  have hs := setup_eq K r hr key custom
  refine ⟨rfl, hh, hk, hs, ?_⟩
  rw [hs]
  apply empty_after K r hr
  rw [List.length_append, Nat.add_mod, hh, hk]
  exact Nat.zero_mod _

private theorem mac_eq (K : QRCS.SCB.Keccak) (r : Nat) (hr : 0 < r)
    (key x custom : Bytes) (parts : List Bytes) (bits : Nat) (hx : parts.flatten = x) :
    macEnd K r key custom parts bits =
      beginXof K r (macBody r key x bits) kmacName custom := by
  rw [named_eq K r hr _ kmacName custom (by rfl)]
  unfold macEnd
  simp only [feed_parts, hx, setup_eq K r hr, ← feed_append,
    seal_feed K r hr 0x04 (by decide), macBody, List.append_assoc]

/-- Operational finalization agrees with the complete cSHAKE message, even
if the right encoding fills or crosses the remaining rate bytes. -/
theorem macStreaming :
    ∀ (K : QRCS.SCB.Keccak) (r : Nat) (key x custom : Bytes) (parts : List Bytes)
      (bits : Nat), 0 < r → parts.flatten = x →
      macEnd K r key custom parts bits =
        beginXof K r (macBody r key x bits) kmacName custom ∧
      macEnd K r key custom parts bits =
        feed K r fresh (header r kmacName custom ++ finish r 0x04 (macBody r key x bits)) ∧
      (macEnd K r key custom parts bits).pending = [] := by
  intro K r key x custom parts bits hr hx
  have h := mac_eq K r hr key x custom parts bits hx
  have hi := initialization K r (macBody r key x bits) kmacName custom hr
  rw [h]
  exact ⟨rfl, hi.2.2.2.1, hi.2.2.2.2⟩

/-- Both operational paths yield the corresponding concrete Keccak byte outputs. -/
theorem macConcrete :
    ∀ (p : XofMode) (key x custom : Bytes) (parts : List Bytes) (n : Nat), parts.flatten = x →
      kmac p key x custom n =
        squeeze keccakF (xofRate p) (macEnd fixed (xofRate p) key custom parts (n * 8)).lanes n ∧
      kmacXof p key x custom n =
        squeeze keccakF (xofRate p) (macEnd fixed (xofRate p) key custom parts 0).lanes n := by
  intro p key x custom parts n hx
  constructor
  · rw [mac_eq fixed _ (rate_pos p) key x custom parts (n * 8) hx]
    rfl
  · rw [mac_eq fixed _ (rate_pos p) key x custom parts 0 hx]
    rfl

/-- XOF prefix consistency and the zero-length coincidence are explicit.
No prefix property is assumed for distinct fixed-output requests. -/
theorem macOutput :
    ∀ (p : XofMode) (key x custom : Bytes) (m n : Nat),
      (kmac p key x custom n).length = n ∧
      (kmacXof p key x custom n).length = n ∧
      (m ≤ n → (kmacXof p key x custom n).take m = kmacXof p key x custom m) ∧
      kmac p key x custom 0 = [] ∧ kmacXof p key x custom 0 = [] := by
  intro p key x custom m n
  have hf := csOutput p (macBody (xofRate p) key x (n * 8)) kmacName custom m n
  have hu := csOutput p (macBody (xofRate p) key x 0) kmacName custom m n
  have hz := csOutput p (macBody (xofRate p) key x 0) kmacName custom 0 0
  have empty := List.length_eq_zero_iff.mp hz.1
  exact ⟨hf.1, hu.1, hu.2.1, empty, empty⟩

end QRCS.SP800185
