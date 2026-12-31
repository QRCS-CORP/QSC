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

/-!
SCB-04. Final SHAKE expansion and the requested output interval.
The initial SCB-01 XOF state already includes the first squeeze permutation.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- The state from which block i is read. Later blocks advance by 24 rounds. -/
def shakeAt (K : Keccak) (p : Profile) (k : Bytes) : Nat → Sponge
  | 0 => beginXof K (rate p) k [] []
  | i + 1 => ⟨K 24 (shakeAt K p k i).lanes, []⟩

/-- The unnamed call starts at the ordinary SHAKE encoding of the active key. -/
theorem shakeAt_zero (K : Keccak) (p : Profile) (k : Bytes) :
    shakeAt K p k 0 = feed K (rate p) fresh (finish (rate p) 0x1f k) :=
  plain_trace K (rate p) (sizes p).1 k

/-- Concatenate count consecutive, complete rate blocks starting at block i. -/
def shakeBlocks (K : Keccak) (p : Profile) (k : Bytes) (i : Nat) : Nat → Bytes
  | 0 => []
  | count + 1 =>
    firstBlock (rate p) (shakeAt K p k i) ++ shakeBlocks K p k (i + 1) count

/-- Each state supplies a full rate block for either profile. -/
theorem rate_length (p : Profile) (s : Sponge) :
    (firstBlock (rate p) s).length = rate p := by
  rw [firstBlock, List.length_take, List.length_ofFn, Nat.min_eq_left (sizes p).2.1]

/-- The untruncated prefix contains exactly count times the rate in bytes. -/
theorem blocks_length (K : Keccak) (p : Profile) (k : Bytes) (i count : Nat) :
    (shakeBlocks K p k i count).length = count * rate p := by
  induction count generalizing i with
  | zero => exact (Nat.zero_mul _).symm
  | succ count ih =>
    rw [shakeBlocks, List.length_append, rate_length, ih, Nat.succ_mul, Nat.add_comm]

/-- The output loop tracks the remaining length and the next block.
Each nonempty step consumes a block but copies only the requested part. -/
def expandLoop (K : Keccak) (p : Profile) (k : Bytes) (i : Nat) : Nat → Bytes
  | 0 => []
  | n + 1 =>
    let copy := min (n + 1) (rate p)
    (firstBlock (rate p) (shakeAt K p k i)).take copy ++
      expandLoop K p k (i + 1) (n + 1 - copy)
termination_by n => n
decreasing_by
  have pos := (sizes p).1
  omega

/-- Expand the last committed key starting at block zero. -/
def expand (K : Keccak) (p : Profile) (k : Bytes) (n : Nat) : Bytes :=
  expandLoop K p k 0 n

/-- Each loop suffix returns the requested prefix of any sufficiently long
sequence of complete blocks, including a short or exact final copy. -/
theorem loop_prefix (K : Keccak) (p : Profile) (k : Bytes) (i n blocks : Nat)
    (h : n ≤ blocks * rate p) :
    expandLoop K p k i n = (shakeBlocks K p k i blocks).take n := by
  induction blocks generalizing i n with
  | zero =>
    rw [Nat.zero_mul] at h
    rw [Nat.eq_zero_of_le_zero h, expandLoop, List.take_zero]
  | succ blocks ih =>
    rw [Nat.succ_mul] at h
    cases n with
    | zero => rw [expandLoop, List.take_zero]
    | succ n =>
      rw [expandLoop, shakeBlocks, List.take_append, rate_length]
      dsimp only
      have rem : n + 1 - min (n + 1) (rate p) = n + 1 - rate p := by omega
      rw [rem, ih _ _ (by omega)]
      have cut (s : Sponge) :
          (firstBlock (rate p) s).take (min (n + 1) (rate p)) =
          (firstBlock (rate p) s).take (n + 1) := by
        rw [← List.take_take, List.take_of_length_le (Nat.le_of_eq (rate_length p s))]
      rw [cut]

/-- The output matches a prefix of the ordinary SHAKE block stream. -/
theorem expand_prefix (K : Keccak) (p : Profile) (k : Bytes) (n blocks : Nat)
    (h : n ≤ blocks * rate p) :
    expand K p k n = (shakeBlocks K p k 0 blocks).take n :=
  loop_prefix K p k 0 n blocks h

/-- Positive rates guarantee termination with exactly the requested length. -/
theorem expand_length (K : Keccak) (p : Profile) (k : Bytes) (n : Nat) :
    (expand K p k n).length = n := by
  have h := Nat.le_mul_of_pos_right n (sizes p).1
  rw [expand_prefix K p k n n h, List.length_take, blocks_length, Nat.min_eq_left h]

end QRCS.SCB.Model
