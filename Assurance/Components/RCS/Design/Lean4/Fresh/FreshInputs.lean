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

import FreshBase

/-! RCS-05. One fixed key domain, bounded authenticated inputs and the fresh record adapter. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Fresh
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record
noncomputable section

abbrev Bytes := List Byte
abbrev Word (n : ℕ) := Fin n → Byte
abbrev Master (p : Profile) := Word (keyBytes p)
abbrev RoundKeys (p : Profile) := Schedule (rounds p)
abbrev MacKey (p : Profile) := Word (macBytes p)
abbrev Tag (p : Profile) := Word (tagBytes p)
abbrev Keys (p : Profile) := RoundKeys p × MacKey p
abbrev Addr (L : ℕ) := Σ n : Fin (L + 1), Word n.val

def octets : Byte ≃ Fin (2^8) :=
  ⟨BitVec.toFin, BitVec.ofFin, fun _ => rfl, fun _ => rfl⟩

instance byteFinite : Finite Byte := Finite.of_injective _ octets.injective

theorem word_card (n : ℕ) : Nat.card (Word n) = 2^(8*n) := by
  rw [Nat.card_fun, Nat.card_congr octets, Nat.card_fin, Nat.card_fin, pow_mul]

theorem block_card : Nat.card Block = 2^256 := word_card 32

def vectorOf (n : ℕ) (b : Bytes) : Word n := fun i => b[i.val]?.getD 0

theorem vector_exact (n : ℕ) (b : Bytes) (h : b.length = n) :
    List.ofFn (vectorOf n b) = b := by
  subst n
  have e : vectorOf b.length b = b.get := by
    funext i
    simp [vectorOf]
  rw [e, List.ofFn_get]

/-- The table uses actual byte strings, with their lengths. Only the finite
space of strings at most L bytes is needed for the entire interaction. -/
def address (L : ℕ) (b : Bytes) : Addr L :=
  if h : b.length ≤ L then ⟨⟨b.length, Nat.lt_succ_of_le h⟩, b.get⟩
  else ⟨⟨0, Nat.zero_lt_succ _⟩, fun _ => 0⟩

def raw {L : ℕ} (i : Addr L) := List.ofFn i.2

theorem address_exact (L : ℕ) (b : Bytes) (h : b.length ≤ L) :
    raw (address L b) = b := by
  rw [address, dite_eq_left h]
  exact List.ofFn_get _

/-- A fixed public environment for all hybrids. The KDF and keyed initialization
use the same 24-round permutation as the KMAC record transition. -/
structure Family where
  perm : Perm
  expand : Perm → Xof
  init : Perm → Profile → Bytes → Lanes

structure Domain where
  info : Bytes
  host : Host
  aadWidths : List ℕ
  payloadWidth : ℕ → ℕ

structure Header where
  nonce : ℕ
  aad : List Bytes

def seed (p : Profile) (e : Family) (d : Domain) (m : Master p) : Stream :=
  e.expand e.perm (rate p) (List.ofFn m) (derivationName p) d.info

def joint (p : Profile) (e : Family) (d : Domain) (m : Master p) : Keys p :=
  let s := seed p e d m
  (scalarKeys p s, vectorOf (macBytes p) (derive p s).macKey)

def blockOracle (p : Profile) (ks : RoundKeys p) (n : ℕ) : Block :=
  encryptBlock p ks (counterBlock n)

def tagOracle (p : Profile) (e : Family) (key : MacKey p) {L : ℕ} (i : Addr L) : Tag p :=
  let m : Mac := ⟨e.init e.perm p (List.ofFn key), []⟩
  vectorOf (tagBytes p) (finish p e.perm (feed p e.perm m (raw i))).1

theorem joint_exact (p : Profile) (e : Family) (d : Domain) (m : Master p) :
    let s := seed p e d m
    initializeKeys (e.expand e.perm) (isExtended p) (List.ofFn m) d.info = some (derive p s) ∧
    List.ofFn (joint p e d m).2 = (derive p s).macKey ∧
    ∀ v : Bool, blockOracle p (joint p e d m).1 = pad p s v := by
  have hl : (List.ofFn m).length = keyBytes p := List.length_ofFn
  refine ⟨?_, vector_exact _ _ (derive_lengths _ _).2.2.1, fun v => ?_⟩
  · rw [initializeKeys, (select_iff _ _ _).mpr ⟨rfl, hl⟩]
    rfl
  · exact pad_agreement _ _ false v

def events (h : Header) (ct : Bytes) := h.aad.map Event.aad ++ [Event.chunk ct true]
def encoded (h : Header) (ct : Bytes) := transcript ⟨h.nonce, 0⟩ (events h ct)
def location (L : ℕ) (h : Header) (ct : Bytes) := address L (encoded h ct)

def overhead : List ℕ → ℕ
  | [] => 0
  | n :: ns => (if n = 0 then 0 else n + 4) + overhead ns

def volume (h : Header) (n : ℕ) := overhead (h.aad.map List.length) + 32 + n + 8

def aadStream (c : Cursor) (as : List Bytes) :=
  transcript c (as.map Event.aad)

theorem aad_size (c : Cursor) (as : List Bytes) :
    (aadStream c as).length = overhead (as.map List.length) := by
  unfold aadStream
  induction as with
  | nil => rfl
  | cons a as ih =>
    cases a <;> simp [transcript, frame, stepCursor, little_length, overhead, ih]
    omega

theorem encoding (h : Header) (ct : Bytes) :
    encoded h ct = aadStream ⟨h.nonce, 0⟩ h.aad ++
      (little 32 h.nonce ++ (ct ++ suffix ⟨h.nonce + charge ct.length, ct.length⟩)) := by
  rcases h with ⟨n, as⟩
  unfold encoded events aadStream
  induction as with
  | nil => simp [transcript, frame, stepCursor, advance, List.append_assoc]
  | cons a as ih =>
    simp only [List.map_cons, List.cons_append, transcript, stepCursor, List.append_assoc] at *
    rw [ih]

theorem encoded_length (h : Header) (ct : Bytes) :
    (encoded h ct).length = volume h ct.length := by
  rw [encoding]
  simp only [List.length_append, aad_size, suffix, little_length, volume]
  omega

/-- The schedule allows a public payload width at each nonce, including
zero, and fixes all AAD widths. The cumulative count starts from zero. -/
def Legal (p : Profile) (d : Domain) (h : Header) (n : ℕ) : Prop :=
  h.nonce < 2^256 ∧ h.aad.map List.length = d.aadWidths ∧ n = d.payloadWidth h.nonce ∧
    (∀ a ∈ h.aad, a.length < 2^32) ∧ n ≤ 2^64 - 42 ∧
    n + tagBytes p ≤ sizeMax d.host ∧ h.nonce + charge n < 2^256

theorem unique_frame (p : Profile) (d : Domain) (h g : Header) (x y : Bytes)
    (hx : Legal p d h x.length) (hy : Legal p d g y.length)
    (same : encoded h x = encoded g y) : h.nonce = g.nonce ∧ h.aad = g.aad ∧ x = y := by
  have eq := same
  rw [encoding, encoding] at eq
  have pre := List.append_inj eq (by rw [aad_size, aad_size, hx.2.1, hy.2.1])
  have le := (List.append_inj pre.2 (by rw [little_length, little_length])).1
  have hn : h.nonce = g.nonce := by
    have e := congrArg decode le
    rw [decode_little _ _ (by have := hx.1; omega),
        decode_little _ _ (by have := hy.1; omega)] at e
    exact e
  unfold encoded at same
  rw [← hn] at same
  have mapA (l : List Bytes) :
      (l.map Event.aad).map shape = (l.map List.length).map Shape.aad := by
    simp only [List.map_map]
    rfl
  have hh : (events h x).map shape = (events g y).map shape := by
    simp only [events, List.map_append, mapA, hx.2.1, hy.2.1, List.map_cons, List.map_nil,
      shape, hx.2.2.1, hy.2.2.1, hn]
  have e := transcript_injective _ _ _ hh same
  unfold events at e
  have part := List.append_inj e (by
    have l := congrArg List.length (hx.2.1.trans hy.2.1.symm)
    simpa using l)
  exact ⟨hn, List.map_injective_iff.mpr (fun _ _ eq => Event.aad.inj eq) part.1,
    (Event.chunk.inj (List.cons.inj part.2).1).1⟩

end
end QRCS.RCS.Fresh
