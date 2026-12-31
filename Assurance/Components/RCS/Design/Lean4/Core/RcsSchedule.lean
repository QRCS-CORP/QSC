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

import RcsRound

/-! RCS-01. A bounded family of round keys, including whitening at position zero. -/

set_option autoImplicit false
namespace QRCS.RCS.Model

/-- Exactly n + 1 blocks of round keys, with no distinctness condition. -/
abbrev Schedule (n : Nat) := Fin (n + 1) → Block

/-- Remove the final key without shifting any earlier index. -/
def front {n : Nat} (ks : Schedule (n + 1)) : Schedule n := fun i => ks i.castSucc

/-- The key at index n, including index zero for a one-key schedule. -/
def endKey {n : Nat} (ks : Schedule n) : Block := ks (Fin.last n)

/-- Apply whitening followed by n full rounds in ascending key order. -/
def forward : (n : Nat) → Schedule n → State → State
  | 0, ks, s => addKey (endKey ks) s
  | n + 1, ks, s => fullRound (endKey ks) (forward n (front ks) s)

/-- Undo the same n full rounds in descending order, then undo whitening. -/
def backward : (n : Nat) → Schedule n → State → State
  | 0, ks, s => addKey (endKey ks) s
  | n + 1, ks, s => backward n (front ks) (undoFull (endKey ks) s)

/-- Covers every prefix, including zero interior rounds. -/
theorem prefix_inverse (n : Nat) (ks : Schedule n) (s : State) :
    backward n ks (forward n ks s) = s ∧ forward n ks (backward n ks s) = s := by
  induction n generalizing s with
  | zero => simp only [backward, forward, key_inverse, and_self]
  | succ n ih =>
    constructor
    · rw [backward, forward, (full_inverse _ _).1, (ih _ _).1]
    · rw [forward, backward, (ih _ _).2, (full_inverse _ _).2]

/-- Indices zero through R - 1, leaving index R for the actual final round. -/
def earlier (p : Profile) (ks : Schedule (rounds p)) : Schedule (rounds p - 1) :=
  fun i => ks ⟨i.val, by omega⟩

def encryptBlock (p : Profile) (ks : Schedule (rounds p)) (b : Block) : Block :=
  pack (lastRound (endKey ks) (forward (rounds p - 1) (earlier p ks) (unpack b)))

def reverseBlock (p : Profile) (ks : Schedule (rounds p)) (b : Block) : Block :=
  pack (backward (rounds p - 1) (earlier p ks) (undoLast (endKey ks) (unpack b)))

/-- Both block identities hold with the same arbitrary fixed schedule. -/
theorem block_inverse (p : Profile) (ks : Schedule (rounds p)) (b : Block) :
    reverseBlock p ks (encryptBlock p ks b) = b ∧ encryptBlock p ks (reverseBlock p ks b) = b := by
  unfold reverseBlock encryptBlock
  constructor
  · rw [unpack_pack, (last_inverse _ _).1, (prefix_inverse _ _ _).1, pack_unpack]
  · rw [unpack_pack, (prefix_inverse _ _ _).2, (last_inverse _ _).2, pack_unpack]

/-- Different first and last keys exist in every profile. -/
theorem distinct_endpoints (p : Profile) :
    ∃ ks : Schedule (rounds p), ks 0 ≠ endKey ks := by
  refine ⟨fun i _ => if i.val = 0 then 0 else 1, ?_⟩
  intro h
  have bad := congrFun h 0
  have nz : rounds p ≠ 0 := by cases p <;> decide
  simp [endKey, nz] at bad

end QRCS.RCS.Model
