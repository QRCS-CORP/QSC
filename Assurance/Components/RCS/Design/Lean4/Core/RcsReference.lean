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

import RcsSchedule

/-! RCS-01. A separate flat indexing of the reference loop at the byte boundary. -/

set_option autoImplicit false
namespace QRCS.RCS.Model

/-- Read the substituted byte at index 4*((c + shift[r]) mod 8) + r. -/
def refByte (b : Block) (c : Fin 8) (r : Fin 4) : Byte :=
  subByte (b ⟨4 * ((c.val + distance r) % 8) + r.val, by omega⟩)

/-- Four rows of the reference matrix, written with their leading 02 coefficient first. -/
def refMix (x : Column) (r : Fin 4) : Byte :=
  match r.val with
  | 0 => mixRow (x 0) (x 1) (x 2) (x 3)
  | 1 => mixRow (x 1) (x 2) (x 3) (x 0)
  | 2 => mixRow (x 2) (x 3) (x 0) (x 1)
  | _ => mixRow (x 3) (x 0) (x 1) (x 2)

theorem ref_mix_eq (x : Column) (r : Fin 4) : refMix x r = mixColumn x r := by
  have h : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 := by omega
  rcases h with h | h | h | h <;> subst r <;> rfl

/-- The flat reference skips the matrix at exactly the last round. -/
def refStep (last : Bool) (k b : Block) : Block :=
  fun i =>
    let x := refByte b (col i)
    (if last then x (row i) else refMix x (row i)) ^^^ k i

theorem ref_step_eq (k b : Block) :
    unpack (refStep false k b) = fullRound k (unpack b) ∧
    unpack (refStep true k b) = lastRound k (unpack b) := by
  constructor <;> funext c r <;>
    simp only [unpack, refStep, (decode_offset c r).1, (decode_offset c r).2,
      Bool.false_eq_true, ↓reduceIte, ref_mix_eq] <;> rfl

/-- The byte loop indexes the original schedule directly. Zero means whitening only. -/
def refLoop {t : Nat} (ks : Schedule t) (b : Block) : (n : Nat) → n ≤ t → Block
  | 0, _ => xorBlock (ks 0) b
  | n + 1, h =>
    refStep false (ks ⟨n + 1, by omega⟩) (refLoop ks b n (by omega))

def restrictKeys {t : Nat} (ks : Schedule t) (n : Nat) (h : n ≤ t) : Schedule n :=
  fun i => ks ⟨i.val, by omega⟩

/-- Every prefix uses exactly the indexed keys of the byte loop. -/
theorem ref_loop_eq {t : Nat} (ks : Schedule t) (b : Block) (n : Nat) (h : n ≤ t) :
    unpack (refLoop ks b n h) = forward n (restrictKeys ks n h) (unpack b) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [refLoop, (ref_step_eq _ _).1, ih, forward]
    rfl

/-- RCS block at the flat reference interface, using index R for the final key. -/
def refBlock (p : Profile) (ks : Schedule (rounds p)) (b : Block) : Block :=
  refStep true (ks (Fin.last (rounds p))) (refLoop ks b (rounds p - 1) (by omega))

theorem reference_eq (p : Profile) (ks : Schedule (rounds p)) (b : Block) :
    refBlock p ks b = encryptBlock p ks b := by
  rw [← pack_unpack (refBlock p ks b), refBlock, (ref_step_eq _ _).2, ref_loop_eq]
  rfl

end QRCS.RCS.Model
