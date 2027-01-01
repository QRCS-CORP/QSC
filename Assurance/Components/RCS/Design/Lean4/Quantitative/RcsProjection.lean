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

import FreshBounds
import OnlineBounds
import QuantitativeBounds

/-! QSA-LEAN-08. A joint derivation row and the simulator prices for both games. -/
set_option autoImplicit false
set_option exponentiation.threshold 2048
namespace QRCS.RCS.Quant
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Fresh
open QRCS.Quantitative (Cipher Environment Factor Prices Usage work Metric Mode
  total ceiling)
noncomputable section

def cipher : Profile → Cipher
  | .r256 => .r14
  | .r256extended => .r22
  | .r512 => .r21
  | .r512extended => .r30

def bits (p : Profile) := 8 * tagBytes p

def encode (b : Byte) : UInt8 := UInt8.ofFin b.toFin
private def decode (b : UInt8) : Byte := BitVec.ofFin b.toFin

private theorem roundTrip (xs : Bytes) : (xs.map encode).map decode = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih => exact congrArg (List.cons x) ih

/-- Use each profile's fixed authenticated name and the supplied customization.
The other rows in the public family are left untouched. -/
def expandRow (e : Family) (p : Profile) (k : Fin (keyBytes p) → UInt8)
    (xs : List UInt8) (i : ℕ) : UInt8 :=
  encode (e.expand e.perm (rate p) (List.ofFn fun j => decode (k j))
    (derivationName p) (xs.map decode) i)

def rows (e : Family) (E : Environment) : Environment
  | .derive .r14 k xs => expandRow e .r256 k xs
  | .derive .r22 k xs => expandRow e .r256extended k xs
  | .derive .r21 k xs => expandRow e .r512 k xs
  | .derive .r30 k xs => expandRow e .r512extended k xs
  | a => E a

def pieces (E : Environment) (d : Domain) : (p : Profile) → Master p →
    (Fin (expanded p) → UInt8) × (Fin (macBytes p) → UInt8)
  | .r256, m =>
      QRCS.Quantitative.splitKeys E .r14 (fun i => encode (m i)) (d.info.map encode)
  | .r256extended, m =>
      QRCS.Quantitative.splitKeys E .r22 (fun i => encode (m i)) (d.info.map encode)
  | .r512, m =>
      QRCS.Quantitative.splitKeys E .r21 (fun i => encode (m i)) (d.info.map encode)
  | .r512extended, m =>
      QRCS.Quantitative.splitKeys E .r30 (fun i => encode (m i)) (d.info.map encode)

private theorem row_eq (p : Profile) (e : Family) (d : Domain) (m : Master p) (i : ℕ) :
    expandRow e p (fun j => encode (m j)) (d.info.map encode) i =
      encode (seed p e d m i) := by
  rw [expandRow, roundTrip]
  rfl

private theorem slices (p : Profile) (e : Family) (E : Environment) (d : Domain)
    (m : Master p) :
    (∀ i, (pieces (rows e E) d p m).1 i = encode (seed p e d m i.val)) ∧
    (∀ j, (pieces (rows e E) d p m).2 j = encode (seed p e d m (macOffset p + j.val))) := by
  constructor
  · intro i
    have h := row_eq p e d m i.val
    cases p <;> exact h
  · intro j
    have h := row_eq p e d m (macOffset p + j.val)
    cases p <;> exact h

/-- Each individual test fits this common call allowance. Setup already
prices the joint reply, and the other coefficients price blocks and tags. -/
def usage (w : Fuel) : Usage :=
  ⟨⟨w.time, 1 + w.blocks + (w.issues + w.checks), w.blocks, w.issues, w.checks, w.bytes⟩, 0, 0⟩

def prices (r : Price) : Prices := ⟨r.setup, 0, r.block, r.record, r.byte⟩

def paid (r : Price) (w : Fuel) := work (prices r) (usage w).limit

theorem paid_eq (r : Price) (w : Fuel) : paid r w = timeLimit r w := by
  simp [paid, prices, usage, work, timeLimit, workLimit, Nat.add_assoc]

theorem projection :
    (∀ p : Profile, QRCS.Quantitative.rounds (cipher p) = rounds p ∧
      QRCS.Quantitative.keyBytes (cipher p) = keyBytes p ∧
      QRCS.Quantitative.keyBytes (cipher p) = tagBytes p ∧
      QRCS.Quantitative.keyBytes (cipher p) = macBytes p ∧
      QRCS.Quantitative.material (cipher p) = expanded p ∧
      QRCS.Quantitative.offset (cipher p) = macOffset p ∧
      (bits p = 256 ∨ bits p = 512) ∧ Nat.card (Tag p) = 2 ^ bits p) ∧
    (∀ (p : Profile) (e : Family) (E : Environment) (d : Domain) (m : Master p),
      (∀ (i : Fin (rounds p + 1)) (j : Fin 32),
        (pieces (rows e E) d p m).1 ⟨32 * i.val + j.val, (round_read p (seed p e d m) i j).1⟩ =
          encode ((joint p e d m).1 i j)) ∧
      (∀ j, (pieces (rows e E) d p m).2 j = encode ((joint p e d m).2 j))) ∧
    (∀ (r : Price) (w : Fuel), paid r w = timeLimit r w ∧
      paid r w - r.setup = workLimit r w ∧
      (usage w).limit.calls = 1 + w.blocks + (w.issues + w.checks) ∧
      (usage w).limit.blocks = w.blocks ∧ (usage w).limit.checks = w.checks ∧
      (usage w).limit.bytes = w.bytes) := by
  refine ⟨?_, ?_, ?_⟩
  · intro p
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, word_card (tagBytes p)⟩
    all_goals cases p <;> decide
  · intro p e E d m
    have h := slices p e E d m
    constructor
    · intro i j
      rw [h.1]
      exact congrArg encode (round_read p (seed p e d m) i j).2.1.symm
    · intro j
      rw [h.2]
      change _ = encode (((derive p (seed p e d m)).macKey[j.val]?).getD 0)
      rw [read_mac _ _ _ j.isLt, Option.getD_some]
  · intro r w
    rw [paid_eq, timeLimit, Nat.add_sub_cancel_left]
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

end
end QRCS.RCS.Quant
