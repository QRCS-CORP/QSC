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
import OnlineCounts
import QuantitativeBounds

/-! QSA-LEAN-09. Recover the two key slices from the normalized CSX
request and map the shared stream interfaces to the actual output blocks. -/
set_option autoImplicit false
set_option exponentiation.threshold 2048
namespace QRCS.CSX.Quant
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
open QRCS.Quantitative (Cipher Environment Factor Prices Usage work Metric Mode
  total ceiling)
noncomputable section

def cipher : Profile → Cipher
  | .csx20 => .c20
  | .csx40 => .c40

def toOctets {n : ℕ} (x : Fresh.Word n) : QRCS.Quantitative.Word n :=
  fun i => UInt8.ofFin (x i).toFin

def fromOctets {n : ℕ} (x : QRCS.Quantitative.Word n) : Fresh.Word n :=
  fun i => BitVec.ofFin (x i).toFin

def normalized (info : Bytes) := toOctets (vectorOf 14 (KeyModel.effectiveName info))

private theorem name_exact (info : Bytes) :
    List.ofFn (fromOctets (normalized info)) = KeyModel.effectiveName info := by
  change List.ofFn (vectorOf 14 (KeyModel.effectiveName info)) = KeyModel.effectiveName info
  apply vector_exact
  unfold KeyModel.effectiveName
  split
  · rfl
  · rw [List.length_append, List.length_take, List.length_replicate]
    omega

/-- Both profiles use one request with the same rate and empty customization.
The row does not add any round-dependent data to the normalized name. -/
def expandRow (e : Family) (k : QRCS.Quantitative.Word 64)
    (name : QRCS.Quantitative.Word 14) (i : ℕ) : UInt8 :=
  UInt8.ofFin (e.expand e.perm ⟨72, fromOctets k, List.ofFn (fromOctets name), []⟩ i).toFin

def rows (e : Family) (E : Environment) : Environment
  | .derive .c20 k name => expandRow e k name
  | .derive .c40 k name => expandRow e k name
  | a => E a

def pieces (E : Environment) (d : Domain) : (p : Profile) → Master p →
    QRCS.Quantitative.Word 64 × QRCS.Quantitative.Word 64
  | .csx20, m => QRCS.Quantitative.splitKeys E .c20 (toOctets m) (normalized d.info)
  | .csx40, m => QRCS.Quantitative.splitKeys E .c40 (toOctets m) (normalized d.info)

private theorem split_exact (p : Profile) (e : Family) (E : Environment) (d : Domain)
    (m : Master p) :
    pieces (rows e E) d p m = (toOctets (joint p e d m).1, toOctets (joint p e d m).2) := by
  have h (i : ℕ) : expandRow e (toOctets m) (normalized d.info) i =
      UInt8.ofFin (seed p e d m i).toFin := by
    rw [expandRow, name_exact]
    rfl
  apply Prod.ext
  · funext i
    change _ = UInt8.ofFin (seed p e d m (0 + i.val)).toFin
    rw [Nat.zero_add]
    have hi := h i.val
    cases p <;> exact hi
  · funext i
    have hi := h (72 + i.val)
    cases p <;> exact hi

private theorem size (p : Profile) (s : Pinned.State) :
    (Pinned.outputBlock p s).length = 128 := by
  rw [Pinned.outputBlock, Pinned.serialize, List.length_flatMap]
  simp [Pinned.leWord]

/-- The output includes word additions and serialization after the rounds. -/
def stream (p : Profile) (key : QRCS.Quantitative.Word 64)
    (ctr : QRCS.Quantitative.Word 16) : QRCS.Quantitative.Word 128 :=
  let s := Pinned.loadKey (fromOctets key) (fromOctets ctr)
  toOctets (n := 128) (fun i => (Pinned.outputBlock p s)[i.val]'(by
    rw [size]
    exact i.isLt))

def family : (p : Profile) → QRCS.Quantitative.CipherFamily (cipher p)
  | .csx20 => stream .csx20
  | .csx40 => stream .csx40

def usage (w : Fuel) : Usage :=
  ⟨⟨w.time, 1 + w.blocks + (w.issues + w.checks), w.blocks, w.issues, w.checks, w.bytes⟩, 0, 0⟩

def prices (r : Price) : Prices := ⟨r.setup, 0, r.block, r.record, r.byte⟩

def paid (r : Price) (w : Fuel) := work (prices r) (usage w).limit

theorem paid_eq (r : Price) (w : Fuel) : paid r w = timeLimit r w := by
  simp [paid, prices, usage, work, timeLimit, workLimit, Nat.add_assoc]

theorem projection :
    (∀ p : Profile, QRCS.Quantitative.rounds (cipher p) = Pinned.rounds p ∧
      QRCS.Quantitative.keyBytes (cipher p) = tagBytes p ∧
      QRCS.Quantitative.material (cipher p) = 64 ∧
      QRCS.Quantitative.offset (cipher p) = 72 ∧ Nat.card (Tag p) = 2 ^ 512) ∧
    (∀ info : Bytes, List.ofFn (fromOctets (normalized info)) = KeyModel.effectiveName info) ∧
    (∀ (p : Profile) (e : Family) (E : Environment) (d : Domain) (m : Master p),
      pieces (rows e E) d p m = (toOctets (joint p e d m).1, toOctets (joint p e d m).2)) ∧
    (∀ (e : Family) (E : Environment) (d : Domain) (m : Pinned.Key),
      pieces (rows e E) d .csx20 m = pieces (rows e E) d .csx40 m) ∧
    (∀ (k : Pinned.Key) (n : ℕ),
      family .csx20 (toOctets k) (toOctets (nonceBytes n)) = toOctets (blockOracle .csx20 k n) ∧
      family .csx40 (toOctets k) (toOctets (nonceBytes n)) = toOctets (blockOracle .csx40 k n)) ∧
    (∀ (r : Price) (w : Fuel), paid r w = timeLimit r w ∧
      paid r w - r.setup = workLimit r w ∧
      (usage w).limit.calls = 1 + w.blocks + (w.issues + w.checks) ∧
      (usage w).limit.blocks = w.blocks ∧ (usage w).limit.checks = w.checks ∧
      (usage w).limit.bytes = w.bytes) ∧
    (∀ (p : Profile) (P : ℕ → Block) (d : Online.Rules) (w : Fuel) (a : Online.Tree p)
        (F : Online.Table w.bytes p) (side : Bool), Online.Admitted p d w Online.initial a →
      let u := Online.usage F (Online.onlineTest w.bytes P side a)
      u.genuine + u.attempts ≤ (usage w).limit.calls ∧
      u.replayed ≤ (usage w).limit.bytes ∧ u.success.toNat ≤ u.attempts ∧
      u.attempts ≤ (usage w).limit.checks) := by
  refine ⟨?_, name_exact, split_exact, fun _ _ _ _ => rfl, fun _ _ => ⟨rfl,rfl⟩, ?_, ?_⟩
  · intro p
    refine ⟨?_, ?_, ?_, ?_, word_card (tagBytes p)⟩
    all_goals cases p <;> rfl
  · intro r w
    rw [paid_eq, timeLimit, Nat.add_sub_cancel_left]
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
  · intro p P d w a F side ok
    obtain ⟨_, hv, hb, hc, hs, _⟩ := Online.actual_counts P d w a F side ok
    exact ⟨Nat.le_trans hc (Nat.le_add_left _ _), hb, hs, hv⟩

end
end QRCS.CSX.Quant
