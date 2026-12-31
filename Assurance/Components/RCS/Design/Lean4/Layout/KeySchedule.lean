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

import KeyExtract
import KeyStore

/-! RCS-02. Logical keys and authenticated initialization at the byte interface. -/

set_option autoImplicit false
namespace QRCS.RCS.Derivation
open QRCS.RCS.Model

/-- Read the temporary schedule. The range proofs below exclude the default
for every byte of every word and lane used by an admitted round. -/
def tempRead (m : Material) (n : Nat) : Byte := (m.roundData[n]?).getD 0

/-- One 32-byte key per index from whitening to the final round. -/
def scalarKeys (p : Profile) (s : Stream) : Fin (rounds p + 1) → Block :=
  fun i => scalarRound (tempRead (derive p s)) i.val

def vectorKeys (p : Profile) (s : Stream) : Fin (rounds p + 1) → Block :=
  fun i => vectorRound (tempRead (derive p s)) i.val

/-- All bytes read by the eight scalar words and two vector lanes lie inside
the temporary buffer, including the last byte of the final key. -/
theorem storage_bounds (p : Profile) (s : Stream) (i : Fin (rounds p + 1)) :
    (∀ w : Fin 8, ∀ b : Fin 4, 4 * (8 * i.val + w.val) + b.val < (derive p s).roundData.length) ∧
    (∀ l : Fin 2, ∀ b : Fin 16, 16 * (2 * i.val + l.val) + b.val < (derive p s).roundData.length) := by
  rw [(derive_lengths p s).1, expanded]
  constructor <;> intro _ _ <;> omega

/-- Scalar and vector extraction agree byte for byte with the XOF prefix. -/
theorem round_read (p : Profile) (s : Stream) (i : Fin (rounds p + 1)) (j : Fin 32) :
    32 * i.val + j.val < expanded p ∧
    scalarKeys p s i j = s (32 * i.val + j.val) ∧
    vectorKeys p s i j = s (32 * i.val + j.val) := by
  have h : 32 * i.val + j.val < expanded p := by unfold expanded; omega
  obtain ⟨hs, hv⟩ := stored_round (tempRead (derive p s)) i.val j
  have hit : tempRead (derive p s) (32 * i.val + j.val) = s (32 * i.val + j.val) := by
    rw [tempRead, read_schedule _ _ _ h, Option.getD_some]
  exact ⟨h, hs.trans hit, hv.trans hit⟩

/-- Every copied byte has exactly one round index and one in-round index. -/
theorem round_coverage (p : Profile) (n : Nat) (hn : n < expanded p) :
    ∃ i : Fin (rounds p + 1), ∃ j : Fin 32, 32 * i.val + j.val = n ∧
      ∀ a : Fin (rounds p + 1), ∀ b : Fin 32, 32 * a.val + b.val = n → a = i ∧ b = j := by
  unfold expanded at hn
  refine ⟨⟨n / 32, by omega⟩, ⟨n % 32, by omega⟩, ?_, ?_⟩
  · dsimp only
    omega
  · intro a b h
    constructor <;> apply Fin.ext <;> dsimp only <;> omega

/-- The arguments to a cSHAKE instance are rate, input key, name and customization. -/
abbrev Xof := Nat → List Byte → List Byte → List Byte → Stream

/-- Key-length dispatch for a valid context, nonce and customization. -/
def initializeKeys (f : Xof) (ext : Bool) (key info : List Byte) : Option Material :=
  (selectProfile ext key.length).map fun p =>
    derive p (f (rate p) key (derivationName p) info)

/-- The selected rate and authenticated name feed one shared stream. -/
theorem initialize_eq (f : Xof) (p : Profile) (key info : List Byte) (h : key.length = keyBytes p) :
    initializeKeys f (isExtended p) key info =
      some (derive p (f (rate p) key (referenceName key.length) info)) := by
  have hs := (select_iff (isExtended p) key.length p).mpr ⟨rfl, h⟩
  rw [initializeKeys, hs, Option.map_some, (name_spec p).2, h]

theorem invalid_length (f : Xof) (ext : Bool) (key info : List Byte) :
    initializeKeys f ext key info = none ↔ key.length ≠ 32 ∧ key.length ≠ 64 := by
  rw [initializeKeys, Option.map_eq_none_iff, reject_iff]

/-- The full tag request on an arbitrary KMAC output stream. -/
def fullTag (p : Profile) (output : Stream) := segment output 0 (tagBytes p)

theorem tag_length (p : Profile) (output : Stream) :
    (fullTag p output).length = tagBytes p ∧
    tagBytes p = keyBytes p ∧ macBytes p = keyBytes p := by
  refine ⟨segment_length _ _ _, ?_⟩
  cases p <;> decide

end QRCS.RCS.Derivation
