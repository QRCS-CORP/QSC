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

import KeccakLayout

/-!
QSA-LEAN-10. Keccak-f[1600] steps in FIPS 202 sections 3.2 and 3.3.
The first coordinate is the column. Rotation offsets are reduced modulo 64.
-/

set_option autoImplicit false
namespace QRCS.Keccak

/-- Reduce an array coordinate modulo the side length. -/
def idx (n : Nat) : Fin 5 := ⟨n % 5, by omega⟩

/-- Column parity. -/
def parity (a : State) (x : Fin 5) : Lane :=
  a x 0 ^^^ a x 1 ^^^ a x 2 ^^^ a x 3 ^^^ a x 4

/-- Theta adds the two neighboring column parities, rotating the right one. -/
def theta (a : State) : State := fun x y =>
  a x y ^^^ (parity a (idx (x.val + 4)) ^^^
    (parity a (idx (x.val + 1))).rotateLeft 1)

/-- Table 2, ordered by x + 5y with coordinates starting at zero. -/
def offsets : List Nat :=
  [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
   41, 45, 15, 21, 8, 18, 2, 61, 56, 14]

/-- Offset of the lane before pi. -/
def shift (x y : Fin 5) : Nat := offsets.getD (x.val + 5 * y.val) 0

/-- Rho rotates each lane by the offset of the source coordinate. -/
def rho (a : State) : State := fun x y => (a x y).rotateLeft (shift x y)

/-- Pi reads the source coordinate of each destination. -/
def piStep (a : State) : State := fun x y => a (idx (x.val + 3 * y.val)) x

/-- Chi updates all five lanes from the same original row. -/
def chi (a : State) : State := fun x y =>
  a x y ^^^ ((~~~(a (idx (x.val + 1)) y)) &&& a (idx (x.val + 2)) y)

/-- Iota constants for rounds zero through twenty-three, least significant bit first. -/
def constants : List Lane :=
  [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]

/-- Add the round constant at the origin only. All scheduled indices are in range. -/
def iota (i : Nat) (a : State) : State := fun x y =>
  if x = 0 ∧ y = 0 then a x y ^^^ constants.getD i 0 else a x y

/-- Mathematical round in step order. -/
def roundSpec (i : Nat) (a : State) : State :=
  iota i (chi (piStep (rho (theta a))))

/-- Fuse the rotation and the destination lookup. -/
def rhoPi (a : State) : State := fun x y =>
  let u := idx (x.val + 3 * y.val)
  (a u x).rotateLeft (shift u x)

/-- Forward row coordinate for a source lane. The destination column is y. -/
def dest (x y : Fin 5) : Fin 5 := idx (2 * x.val + 3 * y.val)

set_option maxRecDepth 4096 in
set_option maxHeartbeats 800000 in
/-- All table accesses are in range. The two forms of pi are inverse, fused
rho-pi sends every input to its specified destination and iota is localized. -/
theorem routing :
    offsets.length = 25 ∧ constants.length = 24 ∧
    (∀ x y : Fin 5, x.val + 5 * y.val < offsets.length ∧ shift x y < 64) ∧
    (∀ i : Fin 24, i.val < constants.length) ∧
    (∀ x y : Fin 5, dest (idx (x.val + 3 * y.val)) x = y) ∧
    (∀ (a : State) (x y : Fin 5), rhoPi a y (dest x y) =
      (a x y).rotateLeft (shift x y)) ∧
    (∀ (a : State) (i : Fin 24), iota i.val a 0 0 = a 0 0 ^^^ constants.getD i.val 0 ∧
      ∀ x y : Fin 5, ¬(x = 0 ∧ y = 0) → iota i.val a x y = a x y) := by
  have inv : ∀ x y : Fin 5, idx (y.val + 3 * (dest x y).val) = x := by decide
  refine ⟨rfl, rfl, by decide, fun i => i.isLt, by decide, ?_, ?_⟩
  · intro a x y
    simp only [rhoPi, inv]
  · intro a i
    exact ⟨by simp [iota], fun x y h => ite_eq_right h⟩

end QRCS.Keccak
