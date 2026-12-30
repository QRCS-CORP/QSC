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

import FrameBytes
import BlockPoly

/-!
QMAC-02. Recover the byte count before recovering the coefficients.
The power index of a leading zero block cannot be inferred from degree.
-/

set_option autoImplicit false
open Polynomial

namespace QRCS.QMAC

/-- The indeterminate represents the hash input. No field point is selected. -/
noncomputable def messagePoly (m : Bytes) : Polynomial (AdjoinRoot modulus) :=
  blockPoly (frame m)

/-- Decode the eight low octets of a coefficient using the QMAC-01 bijection. -/
noncomputable def readCount (c : AdjoinRoot modulus) : ℕ :=
  fromLE (((Equiv.ofBijective encode block_bijection).symm c).val.take 8)

/-- The power-one coefficient is precisely the encoded count block. -/
theorem count_coeff (m : Bytes) :
    (messagePoly m).coeff 1 = encode (lengthBlock m.length) :=
  coeff_one_append (body m) (lengthBlock m.length)

/-- The count fits in its eight-byte little-endian field on the admitted domain. -/
theorem recover_count (m : Bytes) (hm : m.length < 2^64) :
    readCount ((messagePoly m).coeff 1) = m.length := by
  rw [count_coeff, readCount]
  have he := (Equiv.ofBijective encode block_bijection).symm_apply_apply (lengthBlock m.length)
  change (Equiv.ofBijective encode block_bijection).symm (encode (lengthBlock m.length)) =
    lengthBlock m.length at he
  rw [he]
  exact read_length _ hm

/-- Equality of serialized frames fixes the trailer, count and original prefix. -/
theorem bytes_unique (a b : Bytes) (ha : a.length < 2^64) (hb : b.length < 2^64)
    (eq : serialize (frame a) = serialize (frame b)) : a = b := by
  rw [serialize_frame, serialize_frame] at eq
  have width : (lengthBlock a.length).val.length = (lengthBlock b.length).val.length :=
    (lengthBlock a.length).property.trans (lengthBlock b.length).property.symm
  have htail := List.append_inj_right' eq width
  have hcount := congrArg (fun bs : Bytes => fromLE (bs.take 8)) htail
  change fromLE ((lengthBlock a.length).val.take 8) =
    fromLE ((lengthBlock b.length).val.take 8) at hcount
  rw [read_length _ ha, read_length _ hb] at hcount
  exact List.append_inj_left (List.append_inj_left' eq width) hcount

/-- Equality of block sequences implies equality of their unframed messages. -/
theorem blocks_unique (a b : Bytes) (ha : a.length < 2^64) (hb : b.length < 2^64)
    (eq : frame a = frame b) : a = b :=
  bytes_unique a b ha hb (congrArg serialize eq)

/-- Equal formal polynomials imply equal lengths even across different block counts. -/
theorem polynomials_unique (a b : Bytes) (ha : a.length < 2^64) (hb : b.length < 2^64)
    (eq : messagePoly a = messagePoly b) : a = b := by
  have hcount : a.length = b.length := calc
    a.length = readCount ((messagePoly a).coeff 1) := (recover_count a ha).symm
    _ = readCount ((messagePoly b).coeff 1) := by rw [eq]
    _ = b.length := recover_count b hb
  have hsize : (frame a).length = (frame b).length := by
    rw [frame_length, frame_length, hcount]
  exact blocks_unique a b ha hb (blockPoly_injective _ _ hsize eq)

end QRCS.QMAC
