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

import CtrModel
import CtrPad

/-! CSX-03. Feed each pre-increment value to the retained key layout and output function. -/
set_option autoImplicit false
namespace QRCS.CSX.Counter

/-- The CSX-02 word load inverts the CSX-01 little-endian byte projection. -/
theorem pack_store (x : Word) : Pinned.loadLE (Pinned.leByte x) = x := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have ranges : i < 8 ∨ (8 ≤ i ∧ i < 16) ∨ (16 ≤ i ∧ i < 24) ∨ (24 ≤ i ∧ i < 32) ∨
      (32 ≤ i ∧ i < 40) ∨ (40 ≤ i ∧ i < 48) ∨ (48 ≤ i ∧ i < 56) ∨ 56 ≤ i := by omega
  simp [Pinned.loadLE, Pinned.leByte, show (3 : Fin 8).val = 3 by decide,
    show (4 : Fin 8).val = 4 by decide,
    show (5 : Fin 8).val = 5 by decide,
    show (6 : Fin 8).val = 6 by decide,
    show (7 : Fin 8).val = 7 by decide]
  rcases ranges with h|h|h|h|h|h|h|h <;>
    simp (disch := omega) [decide_eq_true, decide_eq_false] <;> congr 1 <;> omega

/-- Nonce bytes in increasing address order, low word first. -/
def nonceBytes (v : Nat) (j : Fin 16) : Byte :=
  let limb := if j.val < 8 then v else v / 2^64
  Pinned.leByte (BitVec.ofNat 64 limb) ⟨j.val % 8, by omega⟩

def inputState (s : Pinned.Octets) (v : Nat) : Pinned.State :=
  Pinned.loadKey (Pinned.atOffset s 0) (nonceBytes v)

/-- The two consecutive scalar state words encode the exact 128-bit block index. -/
theorem input_exact (s : Pinned.Octets) (v : Nat) :
    inputState s v 12 = BitVec.ofNat 64 v ∧
    inputState s v 13 = BitVec.ofNat 64 (v / 2^64) := by
  constructor
  · unfold inputState Pinned.loadKey
    apply Eq.trans _ (pack_store _)
    apply congrArg Pinned.loadLE
    funext b
    simp (disch := omega) [Pinned.loadSource, nonceBytes, show (12 : Fin 16).val = 12 by decide, Nat.mod_eq_of_lt]
  · unfold inputState Pinned.loadKey
    apply Eq.trans _ (pack_store _)
    apply congrArg Pinned.loadLE
    funext b
    simp (disch := omega) [Pinned.loadSource, nonceBytes, show (13 : Fin 16).val = 13 by decide, Nat.mod_eq_of_lt,
      show ¬ (8 + b.val < 8) by omega]

/-- Replacing the counter leaves every cipher-key and fixed-code word unchanged. -/
theorem noncounter (s : Pinned.Octets) (v u : Nat) (i : Fin 16)
    (a : i.val ≠ 12) (b : i.val ≠ 13) : inputState s v i = inputState s u i := by
  unfold inputState Pinned.loadKey
  apply congrArg Pinned.loadLE
  funext j
  unfold Pinned.loadSource
  split
  · rfl
  · split
    · rfl
    · split
      · omega
      · rfl

private theorem output_size (p : Pinned.Profile) (s : Pinned.State) :
    (Pinned.outputBlock p s).length = 128 := by
  rw [Pinned.outputBlock, Pinned.serialize, List.length_flatMap]
  simp [Pinned.leWord]

def pad (p : Pinned.Profile) (s : Pinned.Octets) (v : Nat) : Block :=
  fun j => (Pinned.outputBlock p (inputState s v))[j.val]'(by rw [output_size]; exact j.isLt)

/-- Within-call index i selects one byte from the corresponding post-feed-forward block. -/
theorem csx_byte (p : Pinned.Profile) (s : Pinned.Octets) (start n i : Nat) (hi : i < n) :
    (draw (pad p s) start n).data[i]? =
      (Pinned.outputBlock p (inputState s (start + i / 128)))[i % 128]? := by
  rw [pad_byte _ _ _ _ hi, List.getElem?_eq_getElem (by rw [output_size]; omega)]
  rfl

end QRCS.CSX.Counter
