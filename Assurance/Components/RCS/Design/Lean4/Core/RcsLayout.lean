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

import RcsByte

/-! RCS-01. The block has eight columns of four bytes, regardless of key size. -/

set_option autoImplicit false
namespace QRCS.RCS.Model

/-- The four current QSC profiles in frozen order. -/
inductive Profile where
  | r256 | r256extended | r512 | r512extended
  deriving DecidableEq

def rounds : Profile → Nat
  | .r256 => 14
  | .r256extended => 22
  | .r512 => 21
  | .r512extended => 30

/-- There are R - 1 interior rounds and exactly one last round. -/
theorem profile_rounds (p : Profile) :
    (rounds p - 1) + 1 = rounds p ∧
    (p, rounds p) ∈ [(.r256, 14), (.r256extended, 22), (.r512, 21), (.r512extended, 30)] := by
  cases p <;> decide

/-- A column-major position in a single 32-byte string. -/
def offset (c : Fin 8) (r : Fin 4) : Fin 32 := ⟨4 * c.val + r.val, by omega⟩
def col (i : Fin 32) : Fin 8 := ⟨i.val / 4, by omega⟩
def row (i : Fin 32) : Fin 4 := ⟨i.val % 4, by omega⟩

theorem decode_offset (c : Fin 8) (r : Fin 4) :
    col (offset c r) = c ∧ row (offset c r) = r := by
  constructor <;> apply Fin.ext <;> simp only [col, row, offset] <;> omega

theorem encode_offset (i : Fin 32) : offset (col i) (row i) = i := by
  apply Fin.ext
  simp only [col, row, offset]
  omega

def unpack (b : Block) : State := fun c r => b (offset c r)
def pack (s : State) : Block := fun i => s (col i) (row i)

theorem pack_unpack (b : Block) : pack (unpack b) = b := by
  funext i
  rw [pack, unpack, encode_offset]

theorem unpack_pack (s : State) : unpack (pack s) = s := by
  funext c r
  rw [unpack, pack, (decode_offset c r).1, (decode_offset c r).2]

/-- The 256-bit block rotates rows by 0, 1, 3 and 4 columns. -/
def distance (r : Fin 4) : Nat :=
  match r.val with
  | 0 => 0
  | 1 => 1
  | 2 => 3
  | _ => 4

def rot (c : Fin 8) (k : Nat) : Fin 8 := ⟨(c.val + k) % 8, by omega⟩
def shift (s : State) : State := fun c r => s (rot c (distance r)) r
def unshift (s : State) : State := fun c r => s (rot c (8 - distance r)) r

theorem row_inverse (s : State) : unshift (shift s) = s ∧ shift (unshift s) = s := by
  constructor <;> funext c r <;> unfold shift unshift <;>
    apply congrArg (fun x => s x r) <;> apply Fin.ext <;>
    simp only [rot, distance] <;> split <;> omega

/-- Apply a round key in the same byte order as the input. -/
def addKey (k : Block) (s : State) : State := fun c r => s c r ^^^ k (offset c r)

theorem key_inverse (k : Block) (s : State) : addKey k (addKey k s) = s := by
  funext c r
  simp only [addKey, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

def xorBlock (k x : Block) : Block := fun i => x i ^^^ k i

theorem unpack_xor (k x : Block) : unpack (xorBlock k x) = addKey k (unpack x) := rfl

end QRCS.RCS.Model
