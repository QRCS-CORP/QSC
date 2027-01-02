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

import CsxFamily

/-!
QSA-LEAN-16. Keep the entire response up to and including the KMAC key.
An exchange of the selected coordinates with a spare key pair proves
the exact distribution of both pieces together, including skipped bytes.
-/

set_option autoImplicit false
set_option exponentiation.threshold 2048
set_option maxHeartbeats 1400000
namespace QRCS.CsxSecurity
open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh
open QRCS.Integration QRCS.Keccak QRCS.SP800185
noncomputable section

abbrev Slots := Fin 64 ⊕ Fin 64
abbrev Output := Word 136

/-- The cipher key occupies bytes 0 through 63. The KMAC key starts
at the next 72-byte block. The eight intervening bytes stay in place. -/
def position : Slots → Fin 136
  | .inl i => ⟨i.val, by omega⟩
  | .inr j => ⟨72 + j.val, by omega⟩

def lookup (p : Profile) (k : Keys p) : Slots → Byte
  | .inl i => k.1 i
  | .inr j => k.2 j

def selectKeys (p : Profile) (x : Output) : Keys p :=
  (fun i => x (position (.inl i)), fun j => x (position (.inr j)))

private theorem atSlot (p : Profile) (x : Output) (i : Slots) :
    lookup p (selectKeys p x) i = x (position i) := by
  cases i <;> rfl

/-- Precisely the eight skipped coordinates are outside the image of
the key selection. This identifies both sides of the later exchange. -/
theorem positions :
    Function.Injective position ∧
    (∀ j : Fin 136, (∃ i : Slots, position i = j) ↔ j.val < 64 ∨ 72 ≤ j.val) := by
  constructor
  · intro a b h
    have eq := congrArg Fin.val h
    rcases a with i | u <;> rcases b with k | v <;> simp only [position] at eq
    · rw [show i = k from Fin.ext eq]
    · omega
    · omega
    · rw [show u = v from Fin.ext (by omega)]
  · intro j
    constructor
    · rintro ⟨i, rfl⟩
      cases i <;> simp only [position] <;> omega
    · rintro (left | right)
      · exact ⟨.inl ⟨j.val, left⟩, Fin.ext rfl⟩
      · refine ⟨.inr ⟨j.val - 72, by omega⟩, Fin.ext ?_⟩
        exact Nat.add_sub_of_le right

/-- Read the only expansion prefix needed by the two key consumers. -/
def material (K : QRCS.SCB.Keccak) (p : Profile) (d : Domain) (m : Master p) : Output :=
  fun i => seed p (family K) d m i.val

/-- One named expansion supplies both keys. For any selected transition
and identical master and effective name the round selector is immaterial
to the expansion, even when the supplied information strings differ. -/
theorem materialLaw :
    ∀ (K : QRCS.SCB.Keccak) (p : Profile) (d : Domain) (m : Master p),
      joint p (family K) d m = selectKeys p (material K p d m) ∧
      wire (List.ofFn (material K p d m)) =
        response K 72 (List.ofFn m) (KeyModel.effectiveName d.info) [] 136 ∧
      (∀ (q : Profile) (e : Domain), KeyModel.effectiveName d.info = KeyModel.effectiveName e.info →
        material K p d m = material K q e m) := by
  intro K p d m
  refine ⟨?_, ?_, ?_⟩
  · apply Prod.ext
    · funext i
      change seed p (family K) d m (0 + i.val) = seed p (family K) d m i.val
      rw [Nat.zero_add]
    · rfl
  · let lane := (QRCS.SCB.beginXof K 72 (wire (List.ofFn m))
        (wire (KeyModel.effectiveName d.info)) (wire [])).lanes
    have hp : 0 < (72 : Nat) := by decide
    have hm : (72 : Nat) ≤ 200 := by decide
    have hl : (squeeze (K 24) 72 lane 136).length = 136 := squeeze_length _ _ _ _ hp hm
    rw [wire_word]
    apply List.ext_getElem
    · rw [List.length_ofFn]
      exact hl.symm
    · intro i hi _
      rw [List.length_ofFn] at hi
      rw [List.getElem_ofFn]
      change (response K 72 (List.ofFn m) (KeyModel.effectiveName d.info) []
        (i + 1)).getD i 0 = _
      have pref := squeeze_prefix (K 24) 72 lane (i+1) 136 hp hm hi
      have ht : i < ((squeeze (K 24) 72 lane 136).take (i+1)).length := by
        rw [List.length_take, hl, Nat.min_eq_left hi]
        exact Nat.lt_succ_self i
      unfold response
      rw [← pref, List.getD_eq_getElem?_getD, List.getD_getElem?, dite_eq_left ht,
        List.getElem_take]
      rfl
  · intro q e h
    unfold material seed KeyModel.derivedStream
    rw [h]

private def writeKeys (p : Profile) (x : Output) (k : Keys p) : Output := by
  classical
  exact fun i => if h : ∃ j, position j = i then lookup p k h.choose else x i

private theorem written (p : Profile) (x : Output) (k : Keys p) (j : Slots) :
    writeKeys p x k (position j) = lookup p k j := by
  classical
  have h : ∃ i, position i = position j := ⟨j, rfl⟩
  rw [writeKeys, dite_eq_left h]
  exact congrArg (lookup p k) (positions.1 h.choose_spec)

private theorem readBack (p : Profile) (x : Output) (k : Keys p) :
    selectKeys p (writeKeys p x k) = k := by
  apply Prod.ext
  · funext i
    exact written p x k (.inl i)
  · funext j
    exact written p x k (.inr j)

private theorem restored (p : Profile) (x : Output) (k : Keys p) :
    writeKeys p (writeKeys p x k) (selectKeys p x) = x := by
  classical
  funext i
  by_cases h : ∃ j, position j = i
  · obtain ⟨j,rfl⟩ := h
    rw [written, atSlot]
  · simp only [writeKeys, dite_eq_right h]

/-- The unused bytes stay in place. The selected coordinates trade places
with an independent cipher key and an independent authentication key. -/
private def exchange (p : Profile) : (Output × Keys p) ≃ (Output × Keys p) where
  toFun z := (writeKeys p z.1 z.2, selectKeys p z.1)
  invFun z := (writeKeys p z.1 z.2, selectKeys p z.1)
  left_inv z := Prod.ext (restored p z.1 z.2) (readBack p z.1 z.2)
  right_inv z := Prod.ext (restored p z.1 z.2) (readBack p z.1 z.2)

/-- A uniform response gives the exact independent-key experiment for
every predicate on the pair. There is zero loss at the slicing step. -/
theorem uniformLaw :
    ∀ (p : Profile) (test : Keys p → Prop),
      prob (fun x : Output => test (selectKeys p x)) = prob test := by
  intro p test
  have h : prob (fun z : Output × Keys p => test (selectKeys p z.1)) =
      prob (fun z : Output × Keys p => test z.2) :=
    QRCS.QMAC.Quant.transport (exchange p) (fun z => test z.2)
  rw [product_right (fun z : Output × Keys p => test (selectKeys p z.1)),
    product_left (fun z : Output × Keys p => test z.2)] at h
  exact (avg_const (Keys p) (prob (fun x : Output => test (selectKeys p x)))).symm.trans
    (h.trans (avg_const (Output) (prob test)))

end
end QRCS.CsxSecurity
