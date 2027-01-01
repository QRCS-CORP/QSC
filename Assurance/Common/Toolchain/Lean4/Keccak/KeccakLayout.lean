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

import Std
import SpongeCore

/-!
QSA-LEAN-10. Keccak-f[1600] coordinates and the existing SCB byte state.
Byte z of lane (x,y) holds lane bits 8z through 8z+7, least significant first.
-/

set_option autoImplicit false
namespace QRCS.Keccak

/-- One lane of Keccak-f[1600]. -/
abbrev Lane := BitVec 64

/-- Array A indexed first by column x and then by row y. -/
abbrev State := Fin 5 → Fin 5 → Lane

/-- Byte address of lane byte z in the flat 200-byte state. -/
def laneOffset (x y : Fin 5) (z : Fin 8) : Fin 200 :=
  ⟨8 * (x.val + 5 * y.val) + z.val, by omega⟩

/-- Recover the column of a byte address. -/
private def columnOf (p : Fin 200) : Fin 5 := ⟨p.val / 8 % 5, by omega⟩

/-- Recover the row of a byte address. -/
private def rowOf (p : Fin 200) : Fin 5 := ⟨p.val / 40, by omega⟩

/-- Recover the byte number within the lane. -/
private def octetOf (p : Fin 200) : Fin 8 := ⟨p.val % 8, by omega⟩

private theorem column_offset (x y : Fin 5) (z : Fin 8) :
    columnOf (laneOffset x y z) = x := by
  apply Fin.ext
  simp only [columnOf, laneOffset]
  omega

private theorem row_offset (x y : Fin 5) (z : Fin 8) :
    rowOf (laneOffset x y z) = y := by
  apply Fin.ext
  simp only [rowOf, laneOffset]
  omega

private theorem octet_offset (x y : Fin 5) (z : Fin 8) :
    octetOf (laneOffset x y z) = z := by
  apply Fin.ext
  simp only [octetOf, laneOffset]
  omega

private theorem offset_coords (p : Fin 200) :
    laneOffset (columnOf p) (rowOf p) (octetOf p) = p := by
  apply Fin.ext
  simp only [laneOffset, columnOf, rowOf, octetOf]
  omega

/-- Assemble a fixed-width word in increasing order of bit significance. -/
private def packBits (n : Nat) (f : Fin n → Bool) : BitVec n :=
  BitVec.cast (List.length_ofFn (f := f)) (BitVec.ofBoolListLE (List.ofFn f))

private theorem pack_bit {n : Nat} (f : Fin n → Bool) (i : Fin n) :
    (packBits n f).getLsbD i.val = f i := by
  have hi : i.val < (List.ofFn f).length := by
    rw [List.length_ofFn]
    exact i.isLt
  rw [packBits, BitVec.getLsbD_cast, BitVec.getLsbD_ofBoolListLE,
    List.getD_eq_getElem?_getD, List.getD_getElem?, dite_eq_left hi, List.getElem_ofFn]

/-- Join byte and bit coordinates into the lane bit index. -/
private def bitIndex (z b : Fin 8) : Fin 64 := ⟨8 * z.val + b.val, by omega⟩

/-- Byte containing a given lane bit. -/
private def byteOfBit (i : Fin 64) : Fin 8 := ⟨i.val / 8, by omega⟩

/-- Bit position inside the containing byte. -/
private def withinByte (i : Fin 64) : Fin 8 := ⟨i.val % 8, by omega⟩

private theorem bit_coords (i : Fin 64) : bitIndex (byteOfBit i) (withinByte i) = i := by
  apply Fin.ext
  simp only [bitIndex, byteOfBit, withinByte]
  omega

/-- Read all lanes of a byte state using the little-endian bit convention. -/
def load (s : QRCS.SCB.Lanes) : State :=
  fun x y => packBits 64 fun i =>
    (BitVec.ofFin (w := 8) (s (laneOffset x y (byteOfBit i)))).getLsbD (withinByte i).val

/-- Emit all 200 bytes of a lane array in increasing address order. -/
def store (a : State) : QRCS.SCB.Lanes :=
  fun p => (packBits 8 fun b =>
    (a (columnOf p) (rowOf p)).getLsbD (bitIndex (octetOf p) b).val).toFin

private theorem load_bit (s : QRCS.SCB.Lanes) (x y : Fin 5) (z b : Fin 8) :
    (load s x y).getLsbD (bitIndex z b).val =
      (BitVec.ofFin (w := 8) (s (laneOffset x y z))).getLsbD b.val := by
  have hz : byteOfBit (bitIndex z b) = z := by
    apply Fin.ext
    simp only [byteOfBit, bitIndex]
    omega
  have hb : withinByte (bitIndex z b) = b := by
    apply Fin.ext
    simp only [withinByte, bitIndex]
    omega
  rw [load, pack_bit, hz, hb]

private theorem store_bit (a : State) (p : Fin 200) (b : Fin 8) :
    (BitVec.ofFin (w := 8) (store a p)).getLsbD b.val =
      (a (columnOf p) (rowOf p)).getLsbD (bitIndex (octetOf p) b).val := by
  rw [store, BitVec.ofFin_toFin, pack_bit]

/-- Serializing and reloading preserves every bit of every lane. -/
@[simp] theorem load_store (a : State) : load (store a) = a := by
  funext x y
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  let j : Fin 64 := ⟨i, hi⟩
  have h := (load_bit (store a) x y (byteOfBit j) (withinByte j)).trans
    (store_bit a (laneOffset x y (byteOfBit j)) (withinByte j))
  rw [column_offset, row_offset, octet_offset, bit_coords] at h
  exact h

/-- Loading and serializing preserves every byte of the original state. -/
@[simp] theorem store_load (s : QRCS.SCB.Lanes) : store (load s) = s := by
  funext p
  suffices h : BitVec.ofFin (w := 8) (store (load s) p) = BitVec.ofFin (w := 8) (s p) from
    congrArg BitVec.toFin h
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  let b : Fin 8 := ⟨i, hi⟩
  have h := (store_bit (load s) p b).trans (load_bit s (columnOf p) (rowOf p) (octetOf p) b)
  rw [offset_coords] at h
  exact h

/-- The byte and lane representations are inverse and agree bit for bit at every address. -/
theorem layout :
    (∀ a : State, load (store a) = a) ∧
    (∀ s : QRCS.SCB.Lanes, store (load s) = s) ∧
    (∀ (s : QRCS.SCB.Lanes) (x y : Fin 5) (z b : Fin 8),
      (load s x y).getLsbD (8 * z.val + b.val) =
        (BitVec.ofFin (w := 8) (s (laneOffset x y z))).getLsbD b.val) :=
  ⟨load_store, store_load, load_bit⟩

end QRCS.Keccak
