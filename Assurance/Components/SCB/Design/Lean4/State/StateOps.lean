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

import Profile

/-! SCB-01. State transitions for an exclusively owned context. -/

set_option autoImplicit false
namespace QRCS.SCB

/-- Cache bytes, live key length, sponge rate and public costs. -/
structure State where
  cache : Bytes
  klen : Nat
  spongeRate : Nat
  cpu : Nat
  memory : Nat

/-- Only the active prefix is supplied to SHA3. -/
def State.key (s : State) : Bytes := s.cache.take s.klen

/-- A valid context at a specified width. -/
def live (s : State) (p : Profile) : Prop :=
  s.cache.length = 64 ∧ s.klen = width p ∧ s.spongeRate = rate p ∧ costs s.cpu s.memory

/-- Disposed state of a present context following rejected initialization. -/
def cleared : State := ⟨List.replicate 64 0, 0, 0, 0, 0⟩

/-- Select the profile, squeeze one named block, then copy the active bytes
into the cleared cache. The seed and customization are borrowed byte spans. -/
def initState (K : Keccak) (w : Host) (seed info : Span) (c m : Nat) : State :=
  match selectProfile w seed info c m with
  | none => cleared
  | some p =>
    let block := firstBlock (rate p) (beginXof K (rate p) seed.data scbName info.data)
    ⟨block.take (width p) ++ List.replicate (64 - width p) 0, width p, rate p, c, m⟩

/-- Positive representable input, valid public costs and the two legal
combinations of active width and Keccak rate. -/
abbrev canUpdate (w : Host) (s : State) (x : Span) : Prop :=
  readable x ∧ 0 < x.len ∧ x.len ≤ limit w ∧ costs s.cpu s.memory ∧
    ((s.klen = 32 ∧ s.spongeRate = 136) ∨ (s.klen = 64 ∧ s.spongeRate = 72))

/-- Finalization overwrites exactly the digest-length prefix of the cache.
Invalid arguments cause no change to the state in the guarded path. -/
def update (K : Keccak) (w : Host) (s : State) (x : Span) : State :=
  if canUpdate w s x then
    let n := (200 - s.spongeRate) / 2
    let h := updateHash K s.spongeRate s.key x.data
    let digest := (firstBlock s.spongeRate h).take n
    { s with cache := digest ++ s.cache.drop n }
  else s

private theorem take_prefix (x y : Bytes) (n : Nat) (h : x.length = n) :
    (x ++ y).take n = x := by
  subst n
  exact List.take_left

theorem key_length (s : State) (p : Profile) (hs : live s p) :
    s.key.length = width p := by
  rw [State.key, List.length_take, hs.2.1, hs.1, Nat.min_eq_left (sizes p).2.2.2.1]

/-- Successful initialization agrees with the independent literal encoding. -/
theorem init_spec (K : Keccak) (w : Host) (seed info : Span) (c m : Nat) (p : Profile)
    (hs : selectProfile w seed info c m = some p) :
    let s := initState K w seed info c m
    live s p ∧ s.cpu = c ∧ s.memory = m ∧ s.klen = seed.len ∧
    s.key = firstBytes K (rate p) (width p) (initBytes (rate p) seed.data info.data) ∧
    s.cache.drop s.klen = List.replicate (64 - width p) 0 := by
  obtain ⟨hlen, _, _, _, hc⟩ := (selected w seed info c m p).mp hs
  obtain ⟨hr, hmax, hlt, hw, _⟩ := sizes p
  simp only [initState, hs, named_trace K _ hr]
  let out := firstBytes K (rate p) (width p) (initBytes (rate p) seed.data info.data)
  have ho : out.length = width p := output_length _ _ _ hmax (Nat.le_of_lt hlt)
  refine ⟨⟨?_, rfl, rfl, hc⟩, trivial, trivial, hlen.symm, take_prefix out _ _ ho, ?_⟩
  · change (out ++ List.replicate (64 - width p) 0).length = 64
    rw [List.length_append, ho, List.length_replicate]
    omega
  · change (out ++ _).drop (width p) = _
    exact List.drop_left' ho

/-- On a live state any positive, representable update is admitted. -/
theorem update_ready (w : Host) (s : State) (x : Span) (p : Profile)
    (hs : live s p) (hx : readable x) (hp : 0 < x.len) (hf : x.len ≤ limit w) :
    canUpdate w s x := by
  refine ⟨hx, hp, hf, hs.2.2.2, ?_⟩
  rw [hs.2.1, hs.2.2.1]
  cases p <;> decide

/-- The new key is SHA3 at the retained rate on the old key and all
requested seed bytes. The inactive cache bytes and costs are preserved. -/
theorem update_spec (K : Keccak) (w : Host) (s : State) (x : Span) (p : Profile)
    (hs : live s p) (hx : readable x) (hp : 0 < x.len) (hf : x.len ≤ limit w) :
    let t := update K w s x
    live t p ∧ t.cpu = s.cpu ∧ t.memory = s.memory ∧ t.klen = s.klen ∧
    t.spongeRate = s.spongeRate ∧
    t.key = firstBytes K (rate p) (width p) (finish (rate p) 0x06 (s.key ++ x.data)) ∧
    t.cache.drop t.klen = s.cache.drop s.klen := by
  obtain ⟨hr, hmax, hlt, hw, hd⟩ := sizes p
  have ready := update_ready w s x p hs hx hp hf
  simp only [update, ite_eq_left ready, hs.2.2.1, hd, update_trace K _ hr]
  let out := firstBytes K (rate p) (width p) (finish (rate p) 0x06 (s.key ++ x.data))
  have ho : out.length = width p := output_length _ _ _ hmax (Nat.le_of_lt hlt)
  refine ⟨⟨?_, hs.2.1, rfl, hs.2.2.2⟩, trivial, trivial, trivial, trivial, ?_, ?_⟩
  · change (out ++ s.cache.drop (width p)).length = 64
    rw [List.length_append, ho, List.length_drop, hs.1]
    omega
  · change (out ++ _).take s.klen = out
    exact take_prefix _ _ _ (ho.trans hs.2.1.symm)
  · change (out ++ s.cache.drop (width p)).drop s.klen = _
    rw [hs.2.1]
    exact List.drop_left' ho

end QRCS.SCB
