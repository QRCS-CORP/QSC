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

import SpKmac

/-! QSA-LEAN-11. Executable examples are independent of all theorem proofs. -/

set_option autoImplicit false
namespace QRCS.SP800185
open QRCS.SCB QRCS.Keccak

private def digit (n : Nat) : Char := Char.ofNat (if n < 10 then 48 + n else 87 + n)

private def emit (label : String) (xs : Bytes) : IO Unit :=
  IO.println (label ++ ":" ++ String.ofList
    (xs.flatMap fun b => [digit (b.val / 16), digit (b.val % 16)]))

private def ascending (n : Nat) (start : Nat := 0) : Bytes :=
  (List.range n).map fun i => ⟨(start + i) % 256, by omega⟩

private def samples : IO Unit := do
  let email : Bytes := [69, 109, 97, 105, 108, 32, 83, 105, 103, 110, 97, 116, 117, 114, 101]
  let tagged : Bytes := [77, 121, 32, 84, 97, 103, 103, 101, 100, 32, 65, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110]
  let x := ascending 4
  let k := ascending 32 64
  emit "c128" (cshake .shake128 x [] email 32)
  emit "c256" (cshake .shake256 x [] email 64)
  emit "k128" (kmac .shake128 k x [] 32)
  emit "k256" (kmac .shake256 k x tagged 64)
  emit "x128" (kmacXof .shake128 k x [] 32)
  emit "x256" (kmacXof .shake256 k x tagged 64)
  emit "fallback128" (cshake .shake128 (ascending 5) [] [] 169)
  emit "fallback256" (cshake .shake256 (ascending 5) [] [] 137)
  emit "fallback512" (cshake .qsc512 (ascending 5) [] [] 73)
  let name := ascending 65
  emit "named512" (cshake .qsc512 (ascending 71) name [] 147)
  emit "custom512" (cshake .qsc512 (ascending 72) name (ascending 1) 73)
  let key := ascending 67
  emit "k512a" (kmac .qsc512 key (ascending 68) [] 64)
  emit "k512b" (kmac .qsc512 key (ascending 69) [] 64)
  emit "k512c" (kmac .qsc512 key (ascending 70) [] 64)
  emit "x512a" (kmacXof .qsc512 key (ascending 70) [] 73)
  emit "x512b" (kmacXof .qsc512 key (ascending 70) [] 147)

#eval samples

end QRCS.SP800185
