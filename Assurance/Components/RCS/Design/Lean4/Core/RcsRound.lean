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
import RcsSub
import RcsColumns

/-! RCS-01. Concrete forward and inverse round operations on eight columns. -/

set_option autoImplicit false
namespace QRCS.RCS.Model

def subRows (s : State) : State := shift (fun c r => subByte (s c r))
def undoRows (s : State) : State := fun c r => unsubByte (unshift s c r)
def mix (s : State) : State := fun c => mixColumn (s c)
def unmix (s : State) : State := fun c => unmixColumn (s c)

theorem rows_cancel (s : State) : undoRows (subRows s) = s ∧ subRows (undoRows s) = s := by
  constructor
  · funext c r
    rw [undoRows, subRows, (row_inverse _).1]
    exact (byte_inverse _).1
  · have h : (fun c r => subByte (undoRows s c r)) = unshift s := by
      funext c r
      exact (byte_inverse _).2
    rw [subRows, h, (row_inverse s).2]

theorem mix_cancel (s : State) : unmix (mix s) = s ∧ mix (unmix s) = s := by
  exact ⟨funext fun c => (column_inverse (s c)).1, funext fun c => (column_inverse (s c)).2⟩

/-- Interior rounds include the column transformation before the key XOR. -/
def fullRound (k : Block) (s : State) : State := addKey k (mix (subRows s))
def undoFull (k : Block) (s : State) : State := undoRows (unmix (addKey k s))

/-- The actual last round performs substitution, ShiftRows and the last key XOR. -/
def lastRound (k : Block) (s : State) : State := addKey k (subRows s)
def undoLast (k : Block) (s : State) : State := undoRows (addKey k s)

theorem full_inverse (k : Block) (s : State) :
    undoFull k (fullRound k s) = s ∧ fullRound k (undoFull k s) = s := by
  unfold undoFull fullRound
  constructor
  · rw [key_inverse, (mix_cancel _).1, (rows_cancel _).1]
  · rw [(rows_cancel _).2, (mix_cancel _).2, key_inverse]

theorem last_inverse (k : Block) (s : State) :
    undoLast k (lastRound k s) = s ∧ lastRound k (undoLast k s) = s := by
  unfold undoLast lastRound
  constructor
  · rw [key_inverse, (rows_cancel _).1]
  · rw [(rows_cancel _).2, key_inverse]

/-- Witness that the final operation is genuinely different from an interior
round, independently of the key. The first column before mixing is 01 00 00 00. -/
theorem different_last (k : Block) : ∃ s : State, lastRound k s ≠ fullRound k s := by
  let e : State := fun _ r => if r = 0 then 1 else 0
  refine ⟨undoRows e, ?_⟩
  intro h
  rw [lastRound, fullRound, (rows_cancel e).2] at h
  have eq := congrArg (addKey k) h
  rw [key_inverse, key_inverse] at eq
  have ne : e 0 0 ≠ mix e 0 0 := by unfold e; decide
  exact ne (congrFun (congrFun eq 0) 0)

end QRCS.RCS.Model
