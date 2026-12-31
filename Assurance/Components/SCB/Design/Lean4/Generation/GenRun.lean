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

import GenPass

/-!
SCB-04. Allocation outcomes are explicit. An unsuccessful table allocation
ends the loop before finalization and prevents any output write.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- Loop progress. The counter records only completed key commits. -/
structure Progress where
  active : Bool
  done : Nat
  frame : Frame

/-- The result at the API boundary, augmented with a ghost commit count.
The workspace is no longer visible here. -/
structure Outcome where
  success : Bool
  done : Nat
  ctx : State
  output : Bytes

/-- Finalization reset the hash before this iteration. The key update to
the local accumulator precedes the allocation decision. A failed allocation
discards the accumulator, without committing a new cache key. -/
def iteration (K : Keccak) (p : Profile) (ok : Bool) (table : Nat → Nat)
    (r : Progress) : Progress :=
  if r.active then
    let started := feed K (rate p) fresh r.frame.ctx.key
    if ok then ⟨true, r.done + 1, completeFill K p table r.frame started⟩
    else ⟨false, r.done, r.frame⟩
  else r

/-- Execute the first j loop positions. An inactive loop remains stopped.
The workspace is cleared once, on entry after successful allocation. -/
def drive (K : Keccak) (p : Profile) (s : State) (tables : Tables)
    (ok : Nat → Bool) : Nat → Progress
  | 0 => ⟨true, 0, ⟨s, zeroWorkspace s.memory⟩⟩
  | j + 1 => iteration K p (ok j) (tables j) (drive K p s tables ok j)

/-- Return the loop result to the caller after releasing the workspace. -/
def finishCall (K : Keccak) (p : Profile) (out : Bytes) (n : Nat) (r : Progress) : Outcome :=
  let dst := if r.active then expand K p r.frame.ctx.key n ++ out.drop n else out
  ⟨r.active, r.done, r.frame.ctx, dst⟩

/-- Evaluate a call on the valid domain. The first decision is the workspace
allocation. Only a completed loop can replace the requested destination prefix. -/
def generate (K : Keccak) (p : Profile) (s : State) (out : Bytes) (n : Nat)
    (allocated : Bool) (tables : Tables) (ok : Nat → Bool) : Outcome :=
  if allocated then finishCall K p out n (drive K p s tables ok s.cpu)
  else ⟨false, 0, s, out⟩

/-- A successful workspace request reaches the loop. -/
theorem start_call (K : Keccak) (p : Profile) (s : State) (out : Bytes) (n : Nat)
    (tables : Tables) (ok : Nat → Bool) :
    generate K p s out n true tables ok = finishCall K p out n (drive K p s tables ok s.cpu) := rfl

/-- A failed workspace request returns immediately. -/
theorem workspace_failure (K : Keccak) (p : Profile) (s : State) (out : Bytes) (n : Nat)
    (tables : Tables) (ok : Nat → Bool) :
    generate K p s out n false tables ok = ⟨false, 0, s, out⟩ := rfl

/-- Every table that was used was allocated and populated. No condition
is imposed on a table at or after an allocation failure. -/
def completed (m : Nat) (tables : Tables) (ok : Nat → Bool) (j : Nat) : Prop :=
  ∀ i, i < j → ok i = true ∧ populated m (tables i)

/-- Each possible successful prefix has a constructive table witness. -/
theorem completed_witness (m j : Nat) (hm : 0 < m) :
    completed m (fun _ => scatter m) (fun _ => true) j :=
  fun _ _ => ⟨rfl, table_exists m hm⟩

/-- Each failed position can be reached after any chosen number of successful fills. -/
theorem failure_witness (m j : Nat) (hm : 0 < m) :
    ∃ ok : Nat → Bool, completed m (fun _ => scatter m) ok j ∧ ok j = false := by
  refine ⟨fun i => decide (i < j), ?_, by simp⟩
  exact fun _ hi => ⟨decide_eq_true hi, table_exists m hm⟩

/-- All successful histories refine the same recurrence, independent of the
allocated tables outside the slots written and read by the implementation. -/
theorem drive_spec (K : Keccak) (p : Profile) (s : State) (hs : live s p)
    (tables : Tables) (ok : Nat → Bool) (j : Nat) (ready : completed s.memory tables ok j) :
    drive K p s tables ok j = ⟨true, j, history K p s j⟩ := by
  induction j with
  | zero => rfl
  | succ j ih =>
    have before := ih (fun i hi => ready i (Nat.lt_succ_of_lt hi))
    obtain ⟨success, ht⟩ := ready j (Nat.lt_succ_self _)
    obtain ⟨valid, _, mem, _, _⟩ := history_spec K p s hs j
    have table : populated (history K p s j).ctx.memory (tables j) := by rw [mem]; exact ht
    rw [drive, before, iteration, history]
    simp only [success, ↓reduceIte,
      complete_fill_spec K p _ _ valid.2.2.2.2.2.1 table]

/-- Once any table allocation fails, all later loop positions are inert. -/
theorem drive_stops (K : Keccak) (p : Profile) (s : State) (hs : live s p)
    (tables : Tables) (ok : Nat → Bool) (j : Nat) (ready : completed s.memory tables ok j)
    (fail : ok j = false) (c : Nat) (hj : j < c) :
    drive K p s tables ok c = ⟨false, j, history K p s j⟩ := by
  induction c with
  | zero => omega
  | succ c ih =>
    rw [drive]
    by_cases same : c = j
    · subst c
      rw [drive_spec K p s hs tables ok j ready, fail]
      rfl
    · rw [ih (by omega)]
      rfl

/-- Failed table allocation at j preserves all output and exactly j commits. -/
theorem table_failure (K : Keccak) (p : Profile) (s : State) (hs : live s p)
    (out : Bytes) (n : Nat) (tables : Tables) (ok : Nat → Bool)
    (j : Nat) (hj : j < s.cpu) (ready : completed s.memory tables ok j) (fail : ok j = false) :
    generate K p s out n true tables ok = ⟨false, j, (history K p s j).ctx, out⟩ := by
  rw [start_call, drive_stops K p s hs tables ok j ready fail s.cpu hj]
  rfl

/-- The final expansion uses only the last committed key. It fills exactly
the requested prefix and preserves the remaining caller bytes. -/
theorem generation_success (K : Keccak) (p : Profile) (s : State) (hs : live s p)
    (out : Bytes) (n : Nat) (space : n ≤ out.length)
    (tables : Tables) (ok : Nat → Bool) (ready : completed s.memory tables ok s.cpu) :
    let r := generate K p s out n true tables ok
    let finalState := (history K p s s.cpu).ctx
    r.success = true ∧ r.done = s.cpu ∧ r.ctx = finalState ∧
      r.output = expand K p finalState.key n ++ out.drop n ∧
      r.output.length = out.length ∧ (r.output.take n).length = n ∧
      r.output.drop n = out.drop n ∧
      ∀ blocks : Nat, n ≤ blocks * rate p →
        r.output.take n = (shakeBlocks K p finalState.key 0 blocks).take n := by
  have len := expand_length K p (history K p s s.cpu).ctx.key n
  simp only [start_call, drive_spec K p s hs tables ok s.cpu ready, finishCall, ↓reduceIte]
  refine ⟨trivial, trivial, trivial, trivial, ?_, ?_, ?_, ?_⟩
  · rw [List.length_append, len, List.length_drop, Nat.add_sub_of_le space]
  · rw [List.take_left' len, len]
  · exact List.drop_left' len
  · intro blocks enough
    rw [List.take_left' len, expand_prefix K p _ n blocks enough]

/-- Allocation flags have exactly the two observable possibilities. After
the first failure the remaining flags and all remaining tables are irrelevant. -/
theorem allocation_cases (ok : Nat → Bool) (c : Nat) :
    (∀ i, i < c → ok i = true) ∨
      ∃ j, j < c ∧ (∀ i, i < j → ok i = true) ∧ ok j = false := by
  induction c with
  | zero => exact Or.inl (fun _ h => False.elim (Nat.not_lt_zero _ h))
  | succ c ih =>
    rcases ih with earlier | ⟨j, bound, prior, fail⟩
    · cases step : ok c with
      | false => exact Or.inr ⟨c, Nat.lt_succ_self _, earlier, step⟩
      | true =>
        left
        intro i hi
        by_cases eq : i = c
        · exact eq.symm ▸ step
        · exact earlier i (by omega)
    · exact Or.inr ⟨j, Nat.lt_succ_of_lt bound, prior, fail⟩

/-- The same decisions and starting state have identical outcomes even for
separately built tables. No table is needed when workspace allocation fails. -/
theorem deterministic (K : Keccak) (p : Profile) (s : State) (hs : live s p)
    (out : Bytes) (n : Nat) (allocated : Bool) (a b : Tables) (ok : Nat → Bool)
    (valid : allocated = true → ∀ i, i < s.cpu → ok i = true →
      populated s.memory (a i) ∧ populated s.memory (b i)) :
    generate K p s out n allocated a ok = generate K p s out n allocated b ok := by
  cases allocated with
  | false =>
    exact (workspace_failure K p s out n a ok).trans (workspace_failure K p s out n b ok).symm
  | true =>
    have same : drive K p s a ok s.cpu = drive K p s b ok s.cpu := by
      rcases allocation_cases ok s.cpu with all | ⟨j, hj, prior, fail⟩
      · have ha : completed s.memory a ok s.cpu :=
          fun i hi => ⟨all i hi, (valid rfl i hi (all i hi)).1⟩
        have hb : completed s.memory b ok s.cpu :=
          fun i hi => ⟨all i hi, (valid rfl i hi (all i hi)).2⟩
        exact (drive_spec K p s hs a ok _ ha).trans (drive_spec K p s hs b ok _ hb).symm
      · have ha : completed s.memory a ok j :=
          fun i hi => ⟨prior i hi, (valid rfl i (Nat.lt_trans hi hj) (prior i hi)).1⟩
        have hb : completed s.memory b ok j :=
          fun i hi => ⟨prior i hi, (valid rfl i (Nat.lt_trans hi hj) (prior i hi)).2⟩
        exact (drive_stops K p s hs a ok j ha fail _ hj).trans
          (drive_stops K p s hs b ok j hb fail _ hj).symm
    exact (start_call K p s out n a ok).trans
      ((congrArg (finishCall K p out n) same).trans (start_call K p s out n b ok).symm)

end QRCS.SCB.Model
