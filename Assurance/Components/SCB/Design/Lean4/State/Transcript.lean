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

import LeftEncode
import SpongeCore

/-! SCB-01. Bind the operational call sequence to an explicit byte transcript. -/

set_option autoImplicit false
namespace QRCS.SCB

/-- The eight ASCII bytes of SCB v1.d. The C terminator is excluded. -/
def scbName : Bytes := [0x53, 0x43, 0x42, 0x20, 0x76, 0x31, 0x2e, 0x64]

/-- The independent named cSHAKE transcript before byte alignment.
The rate is in bytes. The name and personalization lengths are in bits. -/
def headerBytes (r : Nat) (info : Bytes) : Bytes :=
  leftEncode r ++ [1, 64, 0x53, 0x43, 0x42, 0x20, 0x76, 0x31, 0x2e, 0x64] ++
    leftEncode (info.length * 8) ++ info

/-- The bytes actually absorbed, including the delimited final block. -/
def initBytes (r : Nat) (seed info : Bytes) : Bytes :=
  align r (headerBytes r info) ++ finish r 0x04 seed

/-- Flush a partial customization block with zeros. At an exact multiple
of the rate the helper leaves the just-completed state unchanged. -/
def flushCustom (K : Keccak) (r : Nat) (s : Sponge) : Sponge :=
  if s.pending.length = 0 then s
  else feed K r s (List.replicate (r - s.pending.length) 0)

theorem flush_spec (K : Keccak) (r : Nat) (hr : 0 < r) (x : Bytes) :
    flushCustom K r (feed K r fresh x) = feed K r fresh (align r x) := by
  have pos : (feed K r fresh x).pending.length = x.length % r := by
    simpa only [fresh, List.length_nil, Nat.zero_add] using feed_position K r hr fresh hr x
  rw [flushCustom, pos, align]
  split <;> simp only [feed_append]

/-- The five updates of qsc_keccak_absorb_custom, followed by its flush. -/
def absorbCustom (K : Keccak) (r : Nat) (name info : Bytes) : Sponge :=
  let s := feed K r fresh (leftEncode r)
  let s := feed K r s (leftEncode (name.length * 8))
  let s := feed K r s name
  let s := feed K r s (leftEncode (info.length * 8))
  flushCustom K r (feed K r s info)

/-- Named calls use cSHAKE. Empty name and empty customization select SHAKE. -/
def beginXof (K : Keccak) (r : Nat) (seed name info : Bytes) : Sponge :=
  if name.isEmpty && info.isEmpty then
    finalizeBytes K r 0x1f (feed K r fresh seed)
  else
    finalizeBytes K r 0x04 (feed K r (absorbCustom K r name info) seed)

/-- Operational helper sequence equals the literal encoded cSHAKE input.
This covers an empty customization as well as multi-block customization. -/
theorem named_trace (K : Keccak) (r : Nat) (hr : 0 < r) (seed info : Bytes) :
    beginXof K r seed scbName info = feed K r fresh (initBytes r seed info) := by
  have words : leftEncode r ++ leftEncode (scbName.length * 8) ++ scbName ++
      leftEncode (info.length * 8) ++ info = headerBytes r info := by
    rw [List.append_assoc (leftEncode r) (leftEncode (scbName.length * 8)) scbName]
    rfl
  have custom : absorbCustom K r scbName info = feed K r fresh (align r (headerBytes r info)) := by
    unfold absorbCustom
    simp only [← feed_append]
    rw [words, flush_spec K r hr]
  have named : (scbName.isEmpty && info.isEmpty) = false := rfl
  simp only [beginXof, named, Bool.false_eq_true, ↓reduceIte, custom]
  rw [← feed_append, seal_feed K r hr _ (by decide), finish_align _ hr]
  rfl

/-- The fill helper's unnamed, uncustomized path uses exactly SHAKE. -/
theorem plain_trace (K : Keccak) (r : Nat) (hr : 0 < r) (key : Bytes) :
    beginXof K r key [] [] = feed K r fresh (finish r 0x1f key) :=
  seal_feed K r hr 0x1f (by decide) key

/-- SHA3 absorbs the current key and update bytes in two ordered calls. -/
def updateHash (K : Keccak) (r : Nat) (key seed : Bytes) : Sponge :=
  let s := feed K r fresh key
  let s := feed K r s seed
  finalizeBytes K r 0x06 s

/-- The second seed is appended directly without a count field or a name. -/
theorem update_trace (K : Keccak) (r : Nat) (hr : 0 < r) (key seed : Bytes) :
    updateHash K r key seed = feed K r fresh (finish r 0x06 (key ++ seed)) := by
  simp only [updateHash, ← feed_append, seal_feed K r hr 0x06 (by decide)]

/-- Finalization in each domain absorbs the entire last block. -/
theorem complete_traces (K : Keccak) (r : Nat) (hr : 0 < r) (seed info key : Bytes) :
    (beginXof K r seed scbName info).pending = [] ∧
    (beginXof K r key [] []).pending = [] ∧ (updateHash K r key seed).pending = [] := by
  refine ⟨?_, sealed_empty K r hr 0x1f (by decide) key, ?_⟩
  · rw [named_trace K r hr, initBytes, ← finish_align r hr,
      ← seal_feed K r hr 0x04 (by decide)]
    exact sealed_empty K r hr _ (by decide) _
  · simp only [updateHash, ← feed_append]
    exact sealed_empty K r hr _ (by decide) _

end QRCS.SCB
