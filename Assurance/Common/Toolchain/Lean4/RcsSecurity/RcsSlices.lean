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

import RcsFamily

/-!
QSA-LEAN-15. Keep the entire response up to and including the KMAC key.
An exchange of the selected coordinates with a spare key pair proves
the exact distribution of both pieces together, including skipped bytes.
-/

set_option autoImplicit false
set_option exponentiation.threshold 2048
set_option maxHeartbeats 1400000
namespace QRCS.RcsSecurity
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
open QRCS.Integration QRCS.Keccak QRCS.SP800185
noncomputable section

abbrev Slots (p : Profile) := (Fin (rounds p + 1) × Fin 32) ⊕ Fin (macBytes p)
abbrev Output (p : Profile) := Word (macOffset p + macBytes p)

/-- Positions in the finite response. The gap after the schedule is unused. -/
def position (p : Profile) : Slots p → Fin (macOffset p + macBytes p)
  | .inl ij => ⟨32 * ij.1.val + ij.2.val, by
    have lim := (profile_bounds p).2.2.1
    unfold expanded at lim
    omega⟩
  | .inr j => ⟨macOffset p + j.val, by omega⟩

def lookup (p : Profile) (k : Keys p) : Slots p → Byte
  | .inl ij => k.1 ij.1 ij.2
  | .inr j => k.2 j

def selectKeys (p : Profile) (x : Output p) : Keys p :=
  (fun i j => x (position p (.inl (i,j))), fun j => x (position p (.inr j)))

private theorem atSlot (p : Profile) (x : Output p) (i : Slots p) :
    lookup p (selectKeys p x) i = x (position p i) := by
  cases i <;> rfl

/-- Positions are distinct across all schedule bytes and both key slices. -/
theorem positions :
    ∀ p : Profile, Function.Injective (position p) := by
  intro p a b h
  have eq := congrArg Fin.val h
  have lim := (profile_bounds p).2.2.1
  unfold expanded at lim
  rcases a with ⟨i,j⟩ | u <;> rcases b with ⟨k,l⟩ | v <;> simp only [position] at eq
  · have hi : i = k := Fin.ext (by omega)
    have hj : j = l := Fin.ext (by omega)
    rw [hi, hj]
  · omega
  · omega
  · have hu : u = v := Fin.ext (by omega)
    rw [hu]

/-- Read one complete string from the shared expansion. -/
def material (K : QRCS.SCB.Keccak) (p : Profile) (d : Domain) (m : Master p) : Output p :=
  fun i => seed p (family K) d m i.val

/-- The indexed stream is a single cSHAKE answer, including the bytes
skipped to reach the next whole block. No additional input is absorbed. -/
theorem materialLaw :
    ∀ (K : QRCS.SCB.Keccak) (p : Profile) (d : Domain) (m : Master p),
      joint p (family K) d m = selectKeys p (material K p d m) ∧
      wire (List.ofFn (material K p d m)) =
        response K (rate p) (List.ofFn m) (derivationName p) d.info
          (macOffset p + macBytes p) := by
  intro K p d m
  constructor
  · apply Prod.ext
    · funext i j
      exact (round_read p (seed p (family K) d m) i j).2.1
    · funext j
      change ((derive p (seed p (family K) d m)).macKey[j.val]?).getD 0 = _
      rw [read_mac _ _ _ j.isLt]
      rfl
  · let lane := (QRCS.SCB.beginXof K (rate p) (wire (List.ofFn m))
        (wire (derivationName p)) (wire d.info)).lanes
    have hr : xofRate (modeAt (rate p)) = rate p := by cases p <;> rfl
    have hp := (profile_bounds p).1
    have hm : rate p ≤ 200 := by cases p <;> decide
    let n := macOffset p + macBytes p
    have hl : (squeeze (K 24) (rate p) lane n).length = n :=
      squeeze_length _ _ _ _ hp hm
    rw [wire_word]
    apply List.ext_getElem
    · rw [List.length_ofFn]
      exact hl.symm
    · intro i hi _
      rw [List.length_ofFn] at hi
      rw [List.getElem_ofFn]
      change (response K (xofRate (modeAt (rate p))) (List.ofFn m) (derivationName p)
        d.info (i + 1)).getD i 0 = _
      rw [hr]
      have pref := squeeze_prefix (K 24) (rate p) lane (i+1) n hp hm hi
      have ht : i < ((squeeze (K 24) (rate p) lane n).take (i+1)).length := by
        rw [List.length_take, hl, Nat.min_eq_left hi]
        exact Nat.lt_succ_self i
      unfold response
      rw [← pref, List.getD_eq_getElem?_getD, List.getD_getElem?, dite_eq_left ht,
        List.getElem_take]
      rfl

private def writeKeys (p : Profile) (x : Output p) (k : Keys p) : Output p := by
  classical
  exact fun i => if h : ∃ j, position p j = i then lookup p k h.choose else x i

private theorem written (p : Profile) (x : Output p) (k : Keys p) (j : Slots p) :
    writeKeys p x k (position p j) = lookup p k j := by
  classical
  have h : ∃ i, position p i = position p j := ⟨j, rfl⟩
  rw [writeKeys, dite_eq_left h]
  exact congrArg (lookup p k) (positions p h.choose_spec)

private theorem readBack (p : Profile) (x : Output p) (k : Keys p) :
    selectKeys p (writeKeys p x k) = k := by
  apply Prod.ext
  · funext i j
    exact written p x k (.inl (i,j))
  · funext j
    exact written p x k (.inr j)

private theorem restored (p : Profile) (x : Output p) (k : Keys p) :
    writeKeys p (writeKeys p x k) (selectKeys p x) = x := by
  classical
  funext i
  by_cases h : ∃ j, position p j = i
  · obtain ⟨j,rfl⟩ := h
    rw [written, atSlot]
  · simp only [writeKeys, dite_eq_right h]

/-- The unused bytes stay in place. The selected coordinates trade places
with an independent round schedule and an independent authentication key. -/
private def exchange (p : Profile) : (Output p × Keys p) ≃ (Output p × Keys p) where
  toFun z := (writeKeys p z.1 z.2, selectKeys p z.1)
  invFun z := (writeKeys p z.1 z.2, selectKeys p z.1)
  left_inv z := Prod.ext (restored p z.1 z.2) (readBack p z.1 z.2)
  right_inv z := Prod.ext (restored p z.1 z.2) (readBack p z.1 z.2)

/-- A uniform response gives the exact independent-key experiment for
every predicate on the pair. There is zero loss at the slicing step. -/
theorem uniformLaw :
    ∀ (p : Profile) (test : Keys p → Prop),
      prob (fun x : Output p => test (selectKeys p x)) = prob test := by
  intro p test
  have h : prob (fun z : Output p × Keys p => test (selectKeys p z.1)) =
      prob (fun z : Output p × Keys p => test z.2) :=
    QRCS.QMAC.Quant.transport (exchange p) (fun z => test z.2)
  rw [product_right (fun z : Output p × Keys p => test (selectKeys p z.1)),
    product_left (fun z : Output p × Keys p => test z.2)] at h
  exact (avg_const (Keys p) (prob (fun x : Output p => test (selectKeys p x)))).symm.trans
    (h.trans (avg_const (Output p) (prob test)))

end
end QRCS.RcsSecurity
