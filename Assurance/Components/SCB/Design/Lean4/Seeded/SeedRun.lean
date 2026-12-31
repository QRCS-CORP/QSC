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

import SeedView
import SeedCount

/-!
SCB-05. Real seeded-output execution using lazy ideal functions.
Fresh words are proposals. Calls at repeated inputs always use the table.
-/

set_option autoImplicit false
namespace QRCS.SCB.Ideal
open Model

/-- Complete private calls before releasing the challenge and public oracle. -/
structure Release where
  table : Table
  output : Bytes

/-- A proposed digest row for each remaining pass, a fresh stream row for
each fill, and a row for final expansion. The workspace passes to the next
iteration unchanged apart from the scatter writes. -/
def chain (d : Config) (Y : Bytes) (T : Table) (key buf : Bytes)
    (fills : List Bytes) : List Bytes → Release
  | [] =>
    let a := streamAddr d key
    ⟨install T a Y, (answer T a Y).take d.n⟩
  | next :: rest =>
    let a := streamAddr d key
    let stream := answer T a (fills.headD [])
    let U := install T a (fills.headD [])
    let b := digestAddr d key buf stream
    let committed := (answer U b next).take (width d.p)
    let V := install U b next
    let buf' := afterLines d.mem buf (blocks d stream) (lineCount d.mem)
    chain d Y V committed buf' fills.tail rest

/-- The seed and the first proposed key are independent. Extra cSHAKE bytes
are sampled separately in case a later public call requests a longer prefix.
The short-list case is unreachable on the sample space. -/
def seeded (d : Config) (Y trailer : Bytes) (fills : List Bytes) : List Bytes → Release
  | seed :: first :: rest =>
    let a := startAddr d seed
    let row := first ++ trailer
    let key := (answer emptyTable a row).take (width d.p)
    chain d Y (install emptyTable a row) key (zeroWorkspace d.mem) fills rest
  | _ => ⟨emptyTable, []⟩

/-- Freshness for the current word and all remaining protected words. -/
private theorem clear_head (d : Config) (T : Table) (k : Bytes) (xs G : List Bytes)
    (h : Clear d T ((k :: xs) ++ G)) :
    (∀ a, candidate d a = k → T a = none) ∧ Clear d T (xs ++ G) := by
  exact ⟨fun a ha => h a (List.mem_cons.mpr (.inl ha)),
    fun a ha => h a (List.mem_cons_of_mem _ ha)⟩

private theorem separate (k : Bytes) (xs G : List Bytes) (h : Good G (k :: xs)) :
    k ∉ xs ++ G ∧ Good G xs := by
  obtain ⟨hx, hn⟩ := List.nodup_cons.mp h.1
  obtain ⟨hg, tail⟩ := List.forall_mem_cons.mp h.2
  exact ⟨fun hit => (List.mem_append.mp hit).elim hx hg, hn, tail⟩

/-- No exceptional word means that the proposed keys are the actual keys.
The fill and digest addresses for a step have different domains. The last
SHAKE call is fresh even though it uses the fill table. -/
theorem chain_clear (d : Config) (Y : Bytes) (G : List Bytes)
    (T : Table) (key buf : Bytes) (fills rest : List Bytes)
    (sz : ∀ x ∈ key :: rest, x.length = width d.p)
    (good : Good G (key :: rest))
    (empty : Clear d T ((key :: rest) ++ G)) :
    let r := chain d Y T key buf fills rest
    r.output = Y.take d.n ∧ Clear d r.table G := by
  induction rest generalizing T key buf fills with
  | nil =>
    have eq := stream_candidate d key (sz key List.mem_cons_self)
    obtain ⟨start, finishFree⟩ := clear_head d T key [] G empty
    have no : candidate d (streamAddr d key) ∉ G := by
      rw [eq]
      exact (separate key [] G good).1
    rw [chain]
    exact ⟨congrArg (List.take d.n) (show answer T (streamAddr d key) Y = Y by
      rw [answer, start _ eq]; rfl), clear_install d T G _ Y finishFree no⟩
  | cons next rest ih =>
    obtain ⟨hk, tail⟩ := List.forall_mem_cons.mp sz
    obtain ⟨start, free⟩ := clear_head d T key (next :: rest) G empty
    obtain ⟨no, other⟩ := separate key (next :: rest) G good
    let a := streamAddr d key
    let row := fills.headD []
    let stream := answer T a row
    let U := install T a row
    let b := digestAddr d key buf stream
    have ea : candidate d a = key := stream_candidate d key hk
    have eb : candidate d b = key := digest_candidate d key buf stream hk
    have ne : b ≠ a := by
      intro h
      have e : Domain.digest = Domain.shake := congrArg Address.domain h
      cases e
    have first : U b = none := by
      unfold U
      rw [install, ite_eq_right ne, start _ eb]
    have commit : (answer U b next).take (width d.p) = next := by
      rw [answer, first]
      exact List.take_of_length_le (Nat.le_of_eq (tail next List.mem_cons_self))
    have f1 := clear_install d T _ a row free (by rw [ea]; exact no)
    have f2 := clear_install d U _ b next f1 (by rw [eb]; exact no)
    rw [chain]
    dsimp only
    rw [commit]
    exact ih _ _ _ _ tail other f2

/-- The private execution leaves every projected public query unassigned.
It returns precisely the same challenge used by the ideal experiment. -/
theorem seeded_clear (d : Config) (Y trailer : Bytes) (fills xs G : List Bytes)
    (size : xs.length = d.cpu + 2) (sz : ∀ x ∈ xs, x.length = width d.p)
    (good : Good G xs) :
    (seeded d Y trailer fills xs).output = Y.take d.n ∧
      Clear d (seeded d Y trailer fills xs).table G := by
  match xs with
  | [] => simp at size
  | [_] => simp at size
  | seed :: first :: rest =>
    obtain ⟨hs, tail⟩ := List.forall_mem_cons.mp sz
    obtain ⟨no, keys⟩ := separate seed (first :: rest) G good
    have clear : Clear d emptyTable ((first :: rest) ++ G) := fun _ _ => rfl
    have init := clear_install d emptyTable _ (startAddr d seed) (first ++ trailer) clear
      (by rw [start_candidate d seed hs]; exact no)
    have prefixEq : (answer emptyTable (startAddr d seed) (first ++ trailer)).take
        (width d.p) = first := List.take_left' (tail first List.mem_cons_self)
    rw [seeded]
    dsimp only
    rw [prefixEq]
    exact chain_clear d Y G _ first _ fills rest tail keys init

end QRCS.SCB.Ideal
