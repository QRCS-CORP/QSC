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

/-!
QMAC-01 uses the 32-byte specialization of the QMAC analysis encoding.
The general digit lemmas below reproduce only its conversion section.
-/

set_option autoImplicit false

namespace QRCS.QMAC

abbrev Octet := Fin 256
abbrev Bytes := List Octet

/-- Read the first byte as the least significant digit in base 256. -/
def fromLE : Bytes → Nat
  | [] => 0
  | b :: bs => b.val + 256 * fromLE bs

/-- Emit exactly the requested number of little-endian bytes. -/
def toLE : Nat → Nat → Bytes
  | 0, _ => []
  | w + 1, n => ⟨n % 256, Nat.mod_lt n (by decide)⟩ :: toLE w (n / 256)

theorem leWidth (w n : Nat) : (toLE w n).length = w := by
  induction w generalizing n with
  | zero => rfl
  | succ w ih => simp only [toLE, List.length_cons, ih]

theorem readAfterWrite (w n : Nat) (h : n < 256 ^ w) :
    fromLE (toLE w n) = n := by
  induction w generalizing n with
  | zero =>
    rw [Nat.pow_zero] at h
    change 0 = n
    omega
  | succ w ih =>
    rw [Nat.pow_succ] at h
    have small : n / 256 < 256 ^ w := by omega
    simp only [toLE, fromLE, ih _ small]
    exact Nat.mod_add_div n 256

theorem writeAfterRead (m : Bytes) : toLE m.length (fromLE m) = m := by
  induction m with
  | nil => rfl
  | cons b bs ih =>
    have bound := b.isLt
    have lo : (b.val + 256 * fromLE bs) % 256 = b.val := by omega
    have hi : (b.val + 256 * fromLE bs) / 256 = fromLE bs := by omega
    simp only [List.length_cons, fromLE, toLE, hi, ih]
    apply congrArg (fun x : Octet => x :: bs)
    exact Fin.ext lo

theorem readBound (m : Bytes) : fromLE m < 256 ^ m.length := by
  induction m with
  | nil => decide
  | cons b bs ih =>
    have bound := b.isLt
    rw [List.length_cons, Nat.pow_succ, fromLE]
    omega

/-- Exactly 32 octets, ordered by increasing address. -/
abbrev Block := { bs : Bytes // bs.length = 32 }

/-- Read the little-endian block without dropping any high bytes. -/
def unpack (m : Block) : Fin (2^256) :=
  ⟨fromLE m.val, by
    have h := readBound m.val
    rw [m.property] at h
    exact h⟩

/-- Write a representative to exactly 32 octets, retaining leading zero bits. -/
def pack (n : Fin (2^256)) : Block := ⟨toLE 32 n.val, leWidth _ _⟩

theorem unpack_pack (n : Fin (2^256)) : unpack (pack n) = n :=
  Fin.ext (readAfterWrite 32 n.val n.isLt)

theorem pack_unpack (m : Block) : pack (unpack m) = m := by
  apply Subtype.ext
  have h := writeAfterRead m.val
  rw [m.property] at h
  exact h

end QRCS.QMAC
