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

import GenFill

/-! SCB-04. A successful pass commits one key and carries the workspace. -/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- Exact message size before SHA3 padding. Each full snapshot contributes
the length of the post-write workspace, including at the final line. -/
theorem hash_prefix_size (K : Keccak) (p : Profile) (m : Nat) (key buf : Bytes)
    (hm : 0 < m) (hb : buf.length = workspace m) (n : Nat) (hn : n ≤ lineCount m) :
    (hashPrefix m key buf (fillBlock K p key) n).length =
      key.length + 16 * n + (n / 4096) * workspace m := by
  rw [← countedAbsorptions]
  induction n with
  | zero => simp [hashPrefix, absorptions]
  | succ n ih =>
    have size := (line_persistence K p m key buf hm hb (n+1) hn).1
    have prior := ih (Nat.le_of_succ_le hn)
    rw [hashPrefix, absorptions, Nat.add_mul]
    by_cases checkpoint : (n + 1) % 4096 = 0
    all_goals
      simp only [checkpoint, ↓reduceIte, List.length_append, (index_octets _).1,
        prior, size, Nat.one_mul, Nat.zero_mul]
      omega

/-- Only the context escapes generation. Memory persists between its fills. -/
structure Frame where
  ctx : State
  buf : Bytes

/-- Exactly the live cache prefix receives the digest. -/
def commitKey (s : State) (digest : Bytes) : State :=
  {s with cache := digest ++ s.cache.drop s.klen}

/-- Closed description of a complete pass with a single encoded SHA3 message. -/
def nextFrame (K : Keccak) (p : Profile) (f : Frame) : Frame :=
  let m := f.ctx.memory
  let blocks := fillBlock K p f.ctx.key
  let msg := hashPrefix m f.ctx.key f.buf blocks (lineCount m)
  let key := firstBytes K (rate p) (width p) (finish (rate p) 0x06 msg)
  ⟨commitKey f.ctx key, afterLines m f.buf blocks (lineCount m)⟩

/-- Operational fill and finalization. The SHA3 input already includes the
active key. Only a successful table allocation reaches this operation. -/
def completeFill (K : Keccak) (p : Profile) (table : Nat → Nat) (f : Frame)
    (initialHash : Sponge) : Frame :=
  let m := f.ctx.memory
  let result := runLines K p m table f.ctx.key f.buf initialHash (workspace m / 64)
  let sealed := finalizeBytes K (rate p) 0x06 result.hash
  let digest := (firstBlock (rate p) sealed).take ((200 - rate p) / 2)
  ⟨commitKey f.ctx digest, result.memory⟩

/-- Folding individual calls and finalizing gives the same frame for every
table populated by the nested scatter loops. -/
theorem complete_fill_spec (K : Keccak) (p : Profile) (table : Nat → Nat) (f : Frame)
    (hm : 0 < f.ctx.memory) (ht : populated f.ctx.memory table) :
    completeFill K p table f (feed K (rate p) fresh f.ctx.key) = nextFrame K p f := by
  dsimp only [completeFill]
  rw [(lineAccounting f.ctx.memory).2, run_lines_spec K p _ table _ _ hm ht _ (Nat.le_refl _)]
  dsimp only
  rw [seal_feed K (rate p) (sizes p).1 0x06 (by decide), (sizes p).2.2.2.2]
  rfl

/-- On the live domain a digest replaces the key while the inactive cache
suffix, rate, length and public costs remain intact. -/
theorem committed_key (s : State) (p : Profile) (key : Bytes)
    (hs : live s p) (hk : key.length = width p) :
    live (commitKey s key) p ∧ (commitKey s key).key = key ∧
      (commitKey s key).cache.drop s.klen = s.cache.drop s.klen := by
  have len := hk.trans hs.2.1.symm
  refine ⟨⟨?_, hs.2⟩, ?_, ?_⟩
  · change (key ++ s.cache.drop s.klen).length = 64
    rw [List.length_append, List.length_drop, hs.1, hk, hs.2.1]
    have := (sizes p).2.2.2.1
    omega
  · exact List.take_left' len
  · exact List.drop_left' len

/-- Reference history. The only zero initialization is the base case. -/
def history (K : Keccak) (p : Profile) (s : State) : Nat → Frame
  | 0 => ⟨s, zeroWorkspace s.memory⟩
  | j + 1 => nextFrame K p (history K p s j)

/-- State and buffer invariant after any number of completed passes. -/
theorem history_spec (K : Keccak) (p : Profile) (s : State) (hs : live s p) (j : Nat) :
    let f := history K p s j
    live f.ctx p ∧ f.ctx.cpu = s.cpu ∧ f.ctx.memory = s.memory ∧
      f.ctx.cache.drop f.ctx.klen = s.cache.drop s.klen ∧
      f.buf.length = workspace s.memory := by
  induction j with
  | zero => exact ⟨hs, rfl, rfl, rfl, zero_length _⟩
  | succ j ih =>
    let f := history K p s j
    obtain ⟨valid, cpu, mem, tail, size⟩ := ih
    have hb : f.buf.length = workspace f.ctx.memory := size.trans (congrArg workspace mem.symm)
    have keep := (line_persistence K p f.ctx.memory f.ctx.key f.buf
      valid.2.2.2.2.2.1 hb _ (Nat.le_refl _)).1
    let msg := hashPrefix f.ctx.memory f.ctx.key f.buf (fillBlock K p f.ctx.key)
      (lineCount f.ctx.memory)
    let key := firstBytes K (rate p) (width p) (finish (rate p) 0x06 msg)
    have hk : key.length = width p :=
      output_length _ _ _ (sizes p).2.1 (Nat.le_of_lt (sizes p).2.2.1)
    obtain ⟨ok, _, suffix⟩ := committed_key f.ctx p key valid hk
    exact ⟨ok, cpu, mem, suffix.trans tail, keep.trans (congrArg workspace mem)⟩

end QRCS.SCB.Model
