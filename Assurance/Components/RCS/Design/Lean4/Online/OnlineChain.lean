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

import FreshPremises

/-! RCS-06. A bounded table domain of complete histories. The real oracle
uses the live lanes after every scheduled squeeze, starting once at the root. -/

set_option autoImplicit false
namespace QRCS.RCS.Online
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

/-- History records the initial counter and every public AAD or ciphertext
call, including empty calls and the exact positions of finalizations. -/
structure History where
  nonce : ℕ
  calls : List Event
  deriving DecidableEq

def cursor (h : History) : Cursor :=
  h.calls.foldl stepCursor ⟨h.nonce, 0⟩

def extend (h : History) (x : Event) : History := ⟨h.nonce, h.calls ++ [x]⟩

/-- A unit per call plus all authenticated bytes, even for replayed prefixes. -/
def mass (h : History) : ℕ :=
  h.calls.length + (transcript ⟨h.nonce,0⟩ h.calls).length

theorem cursor_extend (h : History) (x : Event) :
    cursor (extend h x) = stepCursor (cursor h) x := by
  simp only [cursor, extend, List.foldl_append, List.foldl_cons, List.foldl_nil]

private theorem transcript_snoc (c : Cursor) (xs : List Event) (x : Event) :
    transcript c (xs ++ [x]) = transcript c xs ++ frame (xs.foldl stepCursor c) x := by
  induction xs generalizing c with
  | nil => simp [transcript]
  | cons y ys ih => simp only [List.cons_append, transcript, ih, List.foldl_cons, List.append_assoc]

theorem mass_extend (h : History) (x : Event) :
    mass (extend h x) = mass h + 1 + (frame (cursor h) x).length := by
  simp only [extend, mass, cursor, transcript_snoc, List.length_append, List.length_cons,
    List.length_nil]
  omega

abbrev Node (L : ℕ) := {h : History // h.nonce < 2^256 ∧ mass h ≤ L}

def index (L : ℕ) (h : History) : Node L :=
  if ok : h.nonce < 2^256 ∧ mass h ≤ L then ⟨h, ok⟩
  else ⟨⟨0, []⟩, by decide, Nat.zero_le L⟩

theorem index_exact (L : ℕ) (h : History) (hn : h.nonce < 2^256) (cap : mass h ≤ L) :
    (index L h).val = h := by
  rw [index, dite_eq_left (show h.nonce < 2^256 ∧ mass h ≤ L from ⟨hn, cap⟩)]

theorem index_injective (L : ℕ) (h g : History)
    (hn : h.nonce < 2^256) (hc : mass h ≤ L) (gn : g.nonce < 2^256) (gc : mass g ≤ L) :
    index L h = index L g ↔ h = g := by
  refine ⟨fun eq => ?_, congrArg (index L)⟩
  rw [← index_exact L h hn hc, ← index_exact L g gn gc, eq]

private def pack (L : ℕ) : Event → Option Bool × Addr L
  | .aad xs => (none, address L xs)
  | .chunk xs q => (some q, address L xs)

private def unpack {L : ℕ} : Option Bool × Addr L → Event
  | (none, i) => .aad (raw i)
  | (some q, i) => .chunk (raw i) q

private theorem unpack_transcript (L : ℕ) (c : Cursor) (xs : List Event)
    (h : (transcript c xs).length ≤ L) : (xs.map (pack L)).map unpack = xs := by
  induction xs generalizing c with
  | nil => rfl
  | cons x xs ih =>
    rw [transcript, List.length_append] at h
    rw [List.map_cons, List.map_cons, ih _ ((Nat.le_add_left ..).trans h)]
    have cap : (frame c x).length ≤ L := (Nat.le_add_right ..).trans h
    cases x with
    | aad b =>
      have lim : b.length ≤ L := by
        cases b <;> simp [frame] at cap ⊢
        omega
      rw [pack, unpack, address_exact _ _ lim]
    | chunk b q =>
      have lim : b.length ≤ L := by
        simp only [frame, List.length_append] at cap
        omega
      rw [pack, unpack, address_exact _ _ lim]

private def packed {L : ℕ} (i : Node L) :
    Fin (2^256) × (Fin L → Option (Option Bool × Addr L)) :=
  (⟨i.val.nonce, i.property.1⟩, fun j => (i.val.calls.map (pack L))[j.val]?)

private theorem packed_inj (L : ℕ) : Function.Injective (packed (L := L)) := by
  intro a b eq
  have nonce : a.val.nonce = b.val.nonce := congrArg (fun z => z.1.val) eq
  have ha := a.property.2
  have hb := b.property.2
  unfold mass at ha hb
  have calls : a.val.calls.map (pack L) = b.val.calls.map (pack L) := by
    apply List.ext_getElem?
    intro j
    by_cases lt : j < L
    · exact congrArg (fun z => z.2 ⟨j, lt⟩) eq
    · rw [List.getElem?_eq_none (by rw [List.length_map]; omega),
        List.getElem?_eq_none (by rw [List.length_map]; omega)]
  have same := congrArg (List.map unpack) calls
  rw [unpack_transcript L ⟨a.val.nonce,0⟩ _ ((Nat.le_add_left ..).trans ha),
      unpack_transcript L ⟨b.val.nonce,0⟩ _ ((Nat.le_add_left ..).trans hb)] at same
  apply Subtype.ext
  exact History.mk.injEq .. |>.mpr ⟨nonce,same⟩

instance nodeFinite (L : ℕ) : Finite (Node L) := Finite.of_injective packed (packed_inj L)

/-- The round stream is unused for authenticated ciphertext replay.
Only the selected profile, common permutation and MAC key are needed. -/
def chainState (p : Profile) (e : Family) (key : MacKey p) (h : History) : Context :=
  let z : Context := ⟨⟨h.nonce,0⟩, ⟨e.init e.perm p (List.ofFn key), []⟩⟩
  replay ⟨p, fun _ => 0, e.perm⟩ z h.calls

/-- A checkpoint exposes only the selected prefix of the squeezed lanes. -/
def chainTag (p : Profile) (e : Family) (key : MacKey p) {L : ℕ} (i : Node L) : Tag p :=
  vectorOf (tagBytes p) (tagPrefix p (chainState p e key i.val).mac.lanes)

end
end QRCS.RCS.Online
