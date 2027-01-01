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

import KeccakModes

/-!
QSA-LEAN-10. Byte examples for out-of-kernel cross-checks only.
No exported theorem imports this driver.
-/

set_option autoImplicit false
namespace QRCS.Keccak
open QRCS.SCB

private def digit (n : Nat) : Char := Char.ofNat (if n < 10 then 48 + n else 87 + n)

private def emit (label : String) (xs : Bytes) : IO Unit :=
  IO.println (label ++ ":" ++ String.ofList
    (xs.flatMap fun b => [digit (b.val / 16), digit (b.val % 16)]))

private def boundary (label : String) (r : Nat) (op : Bytes → Bytes) : IO Unit := do
  for size in [r - 1, r] do
    let input : Bytes := (List.range size).map fun i => ⟨i % 256, by omega⟩
    emit (label ++ "_" ++ toString size) (op input)

private def examples : IO Unit := do
  emit "zero" (withPermutation fun K => List.ofFn (K 24 (fun _ => 0)))
  boundary "sha3_224" 144 (sha3 .sha224)
  boundary "sha3_256" 136 (sha3 .sha256)
  boundary "sha3_384" 104 (sha3 .sha384)
  boundary "sha3_512" 72 (sha3 .sha512)
  boundary "sha3_128" 168 (sha3 .qsc128)
  boundary "shake_128" 168 (fun x => shake .shake128 x 339)
  boundary "shake_256" 136 (fun x => shake .shake256 x 275)
  boundary "shake_512" 72 (fun x => shake .qsc512 x 147)

#eval examples

end QRCS.Keccak
