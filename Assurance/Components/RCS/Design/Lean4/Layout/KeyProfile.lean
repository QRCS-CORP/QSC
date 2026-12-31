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

import RcsLayout

/-! RCS-02. Authenticated profiles, domain names and byte lengths. -/

set_option autoImplicit false
namespace QRCS.RCS.Derivation
open QRCS.RCS.Model

/-- Whether this build selects the extended round counts. -/
def isExtended : Profile → Bool
  | .r256 | .r512 => false
  | .r256extended | .r512extended => true

/-- Key-length branch of initialization, with all other input guards satisfied. -/
def selectProfile (ext : Bool) (n : Nat) : Option Profile :=
  if n = 32 then some (if ext then .r256extended else .r256)
  else if n = 64 then some (if ext then .r512extended else .r512)
  else none

/-- Input key size from the public initialization contract. -/
def keyBytes : Profile → Nat
  | .r256 | .r256extended => 32
  | .r512 | .r512extended => 64

/-- Derived KMAC key size in the authenticated expansion. -/
def macBytes : Profile → Nat
  | .r256 | .r256extended => 32
  | .r512 | .r512extended => 64

/-- Full output length requested by the KMAC finalization branch. -/
def tagBytes : Profile → Nat
  | .r256 | .r256extended => 32
  | .r512 | .r512extended => 64

/-- Bytes returned by each complete cSHAKE squeeze at the selected rate. -/
def rate : Profile → Nat
  | .r256 | .r256extended => 136
  | .r512 | .r512extended => 72

/-- The two 17-byte constants for authenticated RCS. -/
def derivationName : Profile → List Byte
  | .r256 | .r256extended =>
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x52, 0x43, 0x53, 0x4b, 0x32, 0x35, 0x36]
  | .r512 | .r512extended =>
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x52, 0x43, 0x53, 0x4b, 0x35, 0x31, 0x32]

/-- Independent reference construction for a valid key length, including the
eight zero bytes, selector and seven ASCII bytes of RCSK256 or RCSK512. -/
def referenceName (n : Nat) : List Byte :=
  [1] ++ List.replicate 8 0 ++ [if n = 32 then 1 else 2] ++
    (if n = 32 then "RCSK256" else "RCSK512").toList.map (fun c => BitVec.ofNat 8 c.toNat)

theorem name_spec (p : Profile) :
    (derivationName p).length = 17 ∧ derivationName p = referenceName (keyBytes p) := by
  cases p <;> decide

theorem select_iff (ext : Bool) (n : Nat) (p : Profile) :
    selectProfile ext n = some p ↔ ext = isExtended p ∧ n = keyBytes p := by
  cases ext <;> cases p <;> unfold selectProfile <;>
    split <;> simp_all [isExtended, keyBytes] <;>
    split <;> simp_all

theorem reject_iff (ext : Bool) (n : Nat) :
    selectProfile ext n = none ↔ n ≠ 32 ∧ n ≠ 64 := by
  unfold selectProfile
  split <;> simp_all

/-- One 32-byte whitening block followed by one for every round. -/
def expanded (p : Profile) := 32 * (rounds p + 1)

/-- Count full squeezes consumed by the schedule, including its partial tail. -/
def blocksNeeded (p : Profile) := (expanded p + rate p - 1) / rate p

/-- First byte of the next full squeeze, where KMAC extraction starts. -/
def macOffset (p : Profile) := blocksNeeded p * rate p

/-- Frozen schedule bytes, KMAC offset, schedule squeezes, discarded bytes,
rate, input key bytes, KMAC key bytes and full tag bytes respectively. -/
def expectedLayout : Profile → Nat × Nat × Nat × Nat × Nat × Nat × Nat × Nat
  | .r256 => (480, 544, 4, 64, 136, 32, 32, 32)
  | .r256extended => (736, 816, 6, 80, 136, 32, 32, 32)
  | .r512 => (704, 720, 10, 16, 72, 64, 64, 64)
  | .r512extended => (992, 1008, 14, 16, 72, 64, 64, 64)

theorem profile_sizes (p : Profile) :
    (expanded p, macOffset p, blocksNeeded p, macOffset p - expanded p,
      rate p, keyBytes p, macBytes p, tagBytes p) = expectedLayout p := by
  cases p <;> rfl

theorem profile_bounds (p : Profile) :
    0 < rate p ∧ macBytes p ≤ rate p ∧ expanded p ≤ macOffset p ∧
    macOffset p < expanded p + rate p ∧ macOffset p % rate p = 0 ∧
    0 < expanded p ∧ 0 < macBytes p := by
  cases p <;> decide

/-- Each key storage form accounts for all 32 bytes of every round key. -/
theorem storage_sizes (p : Profile) :
    (rounds p + 1) * (32 / 4) * 4 = expanded p ∧
    (rounds p + 1) * (32 / 16) * 16 = expanded p := by
  cases p <;> decide

end QRCS.RCS.Derivation
