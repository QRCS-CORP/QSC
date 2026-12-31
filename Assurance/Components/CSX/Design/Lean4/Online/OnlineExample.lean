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

/-! CSX-06. A two-checkpoint witness with one eligible verification. -/
set_option autoImplicit false
namespace QRCS.CSX.Online
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
noncomputable section

def sampleRules : Rules :=
  ⟨[], .w64, fun _ => [.chunk 1 true, .chunk 1 true]⟩

/-- Each one-byte checkpoint uses 25 frame bytes plus one call.
The three complete prefix charges are 26, 52 and 52. -/
def sampleFuel : Fuel := ⟨2, 1, 2, 130, 8⟩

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
  decide

private theorem second_legal (p : Profile) (x : Bytes) (hx : x.length = 1) :
    LegalCall p sampleRules (nextCall x) 1 true := by
  refine ⟨by change 0 < 2^128; decide, ?_, ?_, ?_⟩
  · refine ⟨[], ?_⟩
    simp [nextCall, extend, rootCall, shape, hx, sampleRules]
  · change Within p .w64 ⟨0,0⟩ x.length true ∧ True
    rw [hx]
    exact ⟨(first_legal p).2.2.2, trivial⟩
  · simp [nextCall, extend, cursor, rootCall, stepCursor, advance, hx, Within, space,
      sizeMax, sampleRules, charge]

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
    bill (nextCall x) 1 true = 52 := by
  unfold bill nextCall
  rw [bill_exact, hx]
  rfl

/-- Resume at counter one with one authenticated byte. The second issue and
the candidate verification each include the same retained first prefix.
Only the terminal step's local and interface work remains. -/
theorem sample_usage (x : Bytes) (len : x.length = 1) :
    cursor (nextCall x) = ⟨1,1⟩ ∧
    mass (nextCall x) = 26 ∧
    bill rootCall 1 true = 26 ∧ bill (nextCall x) 1 true = 52 ∧
    debit (disclose (disclose sampleFuel 1 1 (bill rootCall 1 true) true)
        1 1 (bill (nextCall x) 1 true) true) 1 (bill (nextCall x) 1 true) =
      ⟨0,0,0,0,2⟩ := by
  refine ⟨?_, ?_, rfl, second_cost x len, ?_⟩
  · rw [nextCall, cursor_extend, stepCursor, len]
    rfl
  · rw [nextCall, bill_exact, len]
    rfl
  · rw [second_cost x len]
    rfl

theorem sample_safe (p : Profile) (t : Tag p) :
    Parameters p sampleRules sampleFuel ∧
    Admitted p sampleRules sampleFuel initial (twoCheckpoints p t) := by
  constructor
  · exact ⟨by decide, by decide, (profile_bounds p).2.1⟩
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
    · change bill (nextCall x) 1 true ≤ 104
      rw [second_cost x hx]
      decide
    intro y _ _
    rw [Admitted, (changed y).1]
    refine ⟨second_legal p x hx, prefix_ok x y, ?_, ?_, ?_, ?_, ?_⟩
    · simp [afterIssue, nextCall, extend, rootCall, initial, (changed y).2]
    · change 0 < 1
      decide
    · change bill (nextCall x) 1 true ≤ 104 - bill (nextCall x) 1 true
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
    recover _ _ _ _ (by change 0 < 2^128; decide) (by rw [hz, second_cost x hx]; decide)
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
  have h : (1 : Byte) = 0 := congrFun eq ⟨0, (profile_bounds p).2.1⟩
  contradiction

/-- Replacing one response at a fixed history and recording the old
value is a bijection between the full table and a response fiber times
the output alphabet. -/
private theorem uniform_entry {I T : Type} [Finite I] [Finite T] [Nonempty T]
    (i : I) (t : T) :
    prob (fun F : I → T => F i = t) = 1 / (Nat.card T : ℚ) := by
  classical
  let e : ({F : I → T // F i = t} × T) ≃ (I → T) :=
    { toFun := fun x => Function.update x.1.val i x.2
      invFun := fun F => (⟨Function.update F i t, Function.update_self ..⟩, F i)
      left_inv := by
        rintro ⟨⟨F, ht⟩, u⟩
        apply Prod.ext
        · apply Subtype.ext
          change Function.update (Function.update F i u) i t = F
          rw [Function.update_idem, ← ht, Function.update_eq_self]
        · exact Function.update_self ..
      right_inv := by
        intro F
        change Function.update (Function.update F i t) i (F i) = F
        rw [Function.update_idem, Function.update_eq_self] }
  have n : count (fun F : I → T => F i = t) * Nat.card T = Nat.card (I → T) :=
    (Nat.card_prod _ _).symm.trans (Nat.card_congr e)
  unfold prob
  apply (div_eq_div_iff (Nat.cast_pos.mpr Nat.card_pos).ne'
    (Nat.cast_pos.mpr Nat.card_pos).ne').mpr
  rw [← Nat.cast_mul, n, one_mul]

set_option exponentiation.threshold 1024 in
/-- The challenge and arbitrary fixed stream determine the two ciphertexts.
The fresh comparison reads one entry of the uniform history table. -/
theorem sample_exact (p : Profile) (P : ℕ → Block) (b : Bool) (t : Tag p) :
    prob (fun F : Table sampleFuel.bytes p => accepted P F b [] (twoCheckpoints p t)) =
      1 / 2^512 := by
  simp only [sample_outcome]
  rw [uniform_entry, show Nat.card (Tag p) = 2^512 from word_card 64,
    Nat.cast_pow, Nat.cast_ofNat]

set_option exponentiation.threshold 1024 in
/-- Purely illustrative inputs D = Sᵣ = O = 1/1000 make both bounds
informative. No actual primitive gap is inferred. -/
theorem sample_informative (p : Profile) :
    (1/1000 : ℚ) + 1/1000 < 1/2 ∧
      (1/1000 : ℚ) + 1/1000 + (sampleFuel.checks : ℚ) / 2^(8 * tagBytes p) < 1 := by
  norm_num [sampleFuel, tagBytes]

end
end QRCS.CSX.Online
