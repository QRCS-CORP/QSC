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

import KeccakPermutation
import KeccakAbsorb

/-!
QSA-LEAN-10. Whole-byte profiles. Digest widths, rates and output requests
are in bytes. QSC's SHA3-128 and SHAKE512 are explicit extensions.
-/

set_option autoImplicit false
namespace QRCS.Keccak
open QRCS.SCB

inductive HashMode where
  | sha224 | sha256 | sha384 | sha512 | qsc128

inductive XofMode where
  | shake128 | shake256 | qsc512

def hashRate : HashMode → Nat
  | .sha224 => 144
  | .sha256 => 136
  | .sha384 => 104
  | .sha512 => 72
  | .qsc128 => 168

def digestBytes : HashMode → Nat
  | .sha224 => 28
  | .sha256 => 32
  | .sha384 => 48
  | .sha512 => 64
  | .qsc128 => 16

def xofRate : XofMode → Nat
  | .shake128 => 168
  | .shake256 => 136
  | .qsc512 => 72

/-- Byte-aligned SHA3 with the low-order delimited suffix 0x06. -/
def sha3 (p : HashMode) (x : Bytes) : Bytes :=
  withPermutation fun K => sponge K (hashRate p) 0x06 x (digestBytes p)

/-- Byte-aligned SHAKE with the low-order delimited suffix 0x1f. -/
def shake (p : XofMode) (x : Bytes) (n : Nat) : Bytes :=
  withPermutation fun K => sponge K (xofRate p) 0x1f x n

/-- Register the rates, output sizes and capacities. -/
theorem profiles :
    (hashRate .sha224, digestBytes .sha224) = (144, 28) ∧
    (hashRate .sha256, digestBytes .sha256) = (136, 32) ∧
    (hashRate .sha384, digestBytes .sha384) = (104, 48) ∧
    (hashRate .sha512, digestBytes .sha512) = (72, 64) ∧
    (hashRate .qsc128, digestBytes .qsc128) = (168, 16) ∧
    xofRate .shake128 = 168 ∧ xofRate .shake256 = 136 ∧ xofRate .qsc512 = 72 ∧
    (∀ p : HashMode, 0 < digestBytes p ∧ digestBytes p ≤ hashRate p ∧
      hashRate p + 2 * digestBytes p = 200) ∧
    (∀ p : XofMode, 0 < xofRate p ∧ xofRate p < 200) := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro p
    cases p <;> decide
  · intro p
    cases p <;> decide

/-- Every SHA3 digest fits in the first block and agrees with incremental
finalization from arbitrary partitions of the original message. -/
theorem hashes :
    ∀ (p : HashMode) (x : Bytes) (parts : List Bytes), parts.flatten = x →
      (sha3 p x).length = digestBytes p ∧
      sha3 p x = firstBytes fixed (hashRate p) (digestBytes p) (finish (hashRate p) 0x06 x) ∧
      sha3 p x = (List.ofFn (finalizeBytes fixed (hashRate p) 0x06
        (parts.foldl (feed fixed (hashRate p)) fresh)).lanes).take (digestBytes p) := by
  intro p x parts hx
  have hr : 0 < hashRate p := by cases p <;> decide
  have hu : hashRate p ≤ 200 := by cases p <;> decide
  have hw : digestBytes p ≤ hashRate p := by cases p <;> decide
  have hp := absorption fixed (hashRate p) 0x06 x parts (digestBytes p) hr (by decide) hx
  let s := (feed fixed (hashRate p) fresh (finish (hashRate p) 0x06 x)).lanes
  refine ⟨squeeze_length (fixed 24) (hashRate p) s (digestBytes p) hr hu,
    sponge_first fixed (hashRate p) 0x06 x (digestBytes p) hw, ?_⟩
  rw [hp.2.1, sha3, observe_eq, sponge, squeeze_first _ _ _ _ hw]

/-- SHAKE uses one transcript for all output lengths. Arbitrary request
extension preserves the shorter prefix, including at zero and block boundaries. -/
theorem xofs :
    ∀ (p : XofMode) (x : Bytes) (m n : Nat),
      (shake p x n).length = n ∧
      (m ≤ n → (shake p x n).take m = shake p x m) ∧
      (n ≤ xofRate p → shake p x n =
        firstBytes fixed (xofRate p) n (finish (xofRate p) 0x1f x)) ∧
      (∀ parts : List Bytes, parts.flatten = x →
        shake p x n = squeeze keccakF (xofRate p)
          (finalizeBytes fixed (xofRate p) 0x1f
            (parts.foldl (feed fixed (xofRate p)) fresh)).lanes n) := by
  intro p x m n
  have hr : 0 < xofRate p := by cases p <;> decide
  have hu : xofRate p ≤ 200 := by cases p <;> decide
  let s := (feed fixed (xofRate p) fresh (finish (xofRate p) 0x1f x)).lanes
  refine ⟨squeeze_length (fixed 24) (xofRate p) s n hr hu,
    squeeze_prefix (fixed 24) (xofRate p) s m n hr hu,
    sponge_first fixed (xofRate p) 0x1f x n, ?_⟩
  intro parts hx
  exact (absorption fixed (xofRate p) 0x1f x parts n hr (by decide) hx).2.2.2.1.symm

end QRCS.Keccak
