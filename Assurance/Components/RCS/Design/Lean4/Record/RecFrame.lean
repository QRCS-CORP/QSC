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

import CtrGuard

/-! RCS-04. The authenticated bytes for a fixed public sequence of calls. -/

set_option autoImplicit false
namespace QRCS.RCS.Record
open QRCS.RCS.Model QRCS.RCS.Counter

/-- Chunk bytes in an authenticated transcript are ciphertext, excluding the tag. -/
inductive Event where
  | aad (body : List Byte)
  | chunk (body : List Byte) (finalize : Bool)
  deriving DecidableEq

/-- The externally fixed or authenticated schedule carries boundaries and checkpoint flags. -/
inductive Shape where
  | aad (n : Nat)
  | chunk (n : Nat) (finalize : Bool)
  deriving DecidableEq

def shape : Event → Shape
  | .aad b => .aad b.length
  | .chunk b f => .chunk b.length f

/-- Only payloads advance the cursor. The entry KMAC position has no role in the increment. -/
def stepCursor (c : Cursor) : Event → Cursor
  | .aad _ => c
  | .chunk b f => advance c ⟨b.length, f, 0⟩

/-- An empty AAD call contributes no bytes. Even an empty chunk has a counter field. -/
def frame (c : Cursor) : Event → List Byte
  | .aad b => if b.isEmpty then [] else b ++ little 4 b.length
  | .chunk b f => little 32 c.nonce ++ b ++
      (if f then suffix (stepCursor c (.chunk b f)) else [])

/-- Finalization boundaries are explicit in the schedule. No tag is reabsorbed. -/
def transcript (c : Cursor) : List Event → List Byte
  | [] => []
  | e :: es => frame c e ++ transcript (stepCursor c e) es

end QRCS.RCS.Record
