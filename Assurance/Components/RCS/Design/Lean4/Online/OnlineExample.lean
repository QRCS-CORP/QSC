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

import OnlineGame

/-! RCS-06. A two-checkpoint witness with one eligible verification. -/
set_option autoImplicit false
namespace QRCS.RCS.Online
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

def sampleRules : Rules :=
  ⟨[], .w64, fun _ => [.chunk 1 true, .chunk 1 true]⟩

/-- Each one-byte checkpoint uses 41 frame bytes plus one call.
The three complete prefix charges are 42, 84 and 84. -/
def sampleFuel : Fuel := ⟨2, 1, 2, 210, 8⟩

def rootCall : History := ⟨0, []⟩
def nextCall (x : Bytes) := extend rootCall (.chunk x true)

/-- A different one-byte value in the same public slot. -/
def alternative (y : Bytes) : Bytes := if y = [0] then [1] else [0]

private theorem changed (y : Bytes) : (alternative y).length = 1 ∧ alternative y ≠ y := by
  unfold alternative
  split
  · rename_i h
    rw [h]
    decide
  · rename_i h
    exact ⟨rfl, Ne.symm h⟩

/-- The receiver has accepted the first checkpoint. The next check uses
the same first ciphertext and differs from the sender's second ciphertext. -/
def twoCheckpoints (p : Profile) (t : Tag p) : Tree p :=
  .issue 1 rootCall true [1] [2] (fun x _ =>
    .issue 1 (nextCall x) true [3] [4] (fun y _ =>
      .check 1 (nextCall x) (alternative y) t (.done 1 false)))

private theorem first_legal (p : Profile) : LegalCall p sampleRules rootCall 1 true := by
  refine ⟨by decide, ⟨[.chunk 1 true], rfl⟩, trivial, ?_⟩
  unfold Within
  cases p <;> decide

private theorem second_legal (p : Profile) (x : Bytes) (hx : x.length = 1) :
    LegalCall p sampleRules (nextCall x) 1 true := by
  have ht : tagBytes p ≤ 64 := by cases p <;> decide
  refine ⟨by change 0 < 2^256; decide, ?_, ?_, ?_⟩
  · refine ⟨[], ?_⟩
    simp [nextCall, extend, rootCall, shape, hx, sampleRules]
  · change Within p .w64 ⟨0,0⟩ x.length true ∧ True
    rw [hx]
    exact ⟨(first_legal p).2.2.2, trivial⟩
  · simp [nextCall, extend, cursor, rootCall, stepCursor, advance, hx, Within, space,
      sizeMax, sampleRules, charge]
    omega

private theorem prefix_ok (x y : Bytes) :
    authorized (afterIssue (afterIssue initial rootCall x true) (nextCall x) y true)
      (nextCall x) := by
  refine ⟨by simp [afterIssue, initial], ?_⟩
  intro xs z h
  have eq := h.eq_of_length (by
    have le := h.length_le
    simp [nextCall, extend, rootCall] at le ⊢
    omega)
  rw [eq]
  exact List.mem_cons_of_mem _ List.mem_cons_self

private theorem second_cost (x : Bytes) (hx : x.length = 1) :
    bill (nextCall x) 1 true = 84 := by
  unfold bill nextCall
  rw [bill_exact, hx]
  rfl

theorem sample_safe (p : Profile) (t : Tag p) :
    Parameters p sampleRules sampleFuel ∧
    Admitted p sampleRules sampleFuel initial (twoCheckpoints p t) := by
  constructor
  · refine ⟨by decide, by decide, ?_⟩
    cases p <;> decide
  · rw [twoCheckpoints, Admitted]
    refine ⟨first_legal p, ⟨[], rfl⟩, rfl, ?_, by decide, by decide, by decide, by decide, ?_⟩
    · simp [unused, initial]
    intro x hx _
    change x.length = 1 at hx
    rw [Admitted]
    refine ⟨second_legal p x hx, ⟨[], ?_⟩, rfl, ?_, by decide, by decide, ?_, by decide, ?_⟩
    · simp [afterIssue, nextCall, extend, rootCall]
    · simp [afterIssue, unused, initial, nextCall, extend, cursor, rootCall,
        stepCursor, advance, hx, charge]
    · change bill (nextCall x) 1 true ≤ 168
      rw [second_cost x hx]
      decide
    intro y _ _
    rw [Admitted, (changed y).1]
    refine ⟨second_legal p x hx, prefix_ok x y, ?_, ?_, ?_, ?_, ?_⟩
    · simp [afterIssue, nextCall, extend, rootCall, initial, (changed y).2]
    · change 0 < 1
      decide
    · change bill (nextCall x) 1 true ≤ 168 - bill (nextCall x) 1 true
      rw [second_cost x hx]
    · change 1 + 1 ≤ 4
      decide
    · rw [Admitted]
      change 1 + 1 ≤ 2
      decide

private theorem distinct_input (x y : Bytes) (hx : x.length = 1) (hy : y.length = 1) :
    addr sampleFuel.bytes (nextCall x) (alternative y) true ∉
      [addr sampleFuel.bytes (nextCall x) y true, addr sampleFuel.bytes rootCall x true] := by
  intro mem
  have m := List.mem_map_of_mem (f := fun i : Node sampleFuel.bytes => i.val) mem
  have cap (z : Bytes) (hz : z.length = 1) :
      (addr sampleFuel.bytes (nextCall x) z true).val = extend (nextCall x) (.chunk z true) :=
    recover _ _ _ _ (by change 0 < 2^256; decide) (by rw [hz, second_cost x hx]; decide)
  simp only [List.map_cons, List.map_nil, cap (alternative y) (changed y).1, cap y hy,
    recover sampleFuel.bytes rootCall x true (by decide) (by rw [hx]; decide)] at m
  simp [nextCall, rootCall, extend, (changed y).2] at m

/-- The sole attempt reaches the comparison at a new address for both
challenge bits, with the full prefix determined by the first response. -/
theorem sample_outcome (p : Profile) (P : ℕ → Block) (F : Table sampleFuel.bytes p)
    (b : Bool) (t : Tag p) :
    let x := crypt P 0 (choose b [1] [2])
    let y := crypt P (cursor (nextCall x)).nonce (choose b [3] [4])
    accepted P F b [] (twoCheckpoints p t) ↔
      F (addr sampleFuel.bytes (nextCall x) (alternative y) true) = t := by
  let x := crypt P 0 (choose b [1] [2])
  let y := crypt P (cursor (nextCall x)).nonce (choose b [3] [4])
  have hx : x.length = 1 := by unfold x; rw [crypt_length]; cases b <;> rfl
  have hy : y.length = 1 := by unfold y; rw [crypt_length]; cases b <;> rfl
  have fresh := distinct_input x y hx hy
  have cn : (cursor rootCall).nonce = 0 := rfl
  simp only [twoCheckpoints, accepted, cn, ↓reduceIte]
  simp only [x, y] at fresh
  simp only [fresh]
  simp

/-- These are two members of the finite comparison-table space. This
exhibits both possible verdicts without a claim about any real tag key. -/
theorem sample_branches (p : Profile) (P : ℕ → Block) (b : Bool) :
    let a := twoCheckpoints p (fun _ => 0)
    accepted P (L := sampleFuel.bytes) (fun _ _ => 0) b [] a ∧
    ¬accepted P (L := sampleFuel.bytes) (fun _ _ => 1) b [] a := by
  dsimp only
  simp only [sample_outcome]
  refine ⟨trivial, ?_⟩
  intro eq
  have h : (1 : Byte) = 0 := congrFun eq ⟨0, by cases p <;> decide⟩
  contradiction

set_option exponentiation.threshold 1024 in
/-- Purely illustrative inputs D = P = O = 1/1000 make both bounds
informative. No actual primitive gap is inferred. -/
theorem sample_informative (p : Profile) :
    (1/1000 : ℚ) + 1/1000 +
      ((sampleFuel.blocks : ℚ) * ((sampleFuel.blocks - 1 : ℕ) : ℚ) / 2^257) < 1/2 ∧
      (1/1000 : ℚ) + 1/1000 + (sampleFuel.checks : ℚ) / 2^(8 * tagBytes p) < 1 := by
  cases p <;> norm_num [sampleFuel, tagBytes]

end
end QRCS.RCS.Online
