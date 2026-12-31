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

/-!
SCB-05. Typed, encoded inputs to the three ideal interfaces for one fixed
profile. Fill and output share the SHAKE interface. Their roles are not tags.
-/

set_option autoImplicit false
namespace QRCS.SCB.Ideal
open Model

/-- Fixed public parameters and classical resource limits. -/
structure Config where
  p : Profile
  host : Host
  info : Bytes
  cpu : Nat
  mem : Nat
  n : Nat
  q : Nat
  budget : Nat

/-- Successful fresh generation under the public size guards. -/
def Admitted (d : Config) : Prop :=
  costs d.cpu d.mem ∧ d.info.length ≤ limit d.host / 8 ∧ 0 < d.n ∧ d.n ≤ limit d.host

/-- Length of the complete XOF tape used by one fill. -/
def fillSize (d : Config) := lineCount d.mem * rate d.p

/-- Finite stream length sufficient for every internal and external request. -/
def spanSize (d : Config) :=
  max (width d.p) (max d.n (max (fillSize d) d.budget))

/-- Each typed domain uses a consistent table at the chosen rate. -/
inductive Domain where
  | named
  | digest
  | shake
  deriving DecidableEq

/-- A domain and the complete encoded input, without any requested output length. -/
structure Address where
  domain : Domain
  input : Bytes
  deriving DecidableEq

/-- The fixed SCB v1.d name and public customization precede the seed. -/
def startAddr (d : Config) (seed : Bytes) : Address :=
  ⟨.named, initBytes (rate d.p) seed d.info⟩

/-- The empty-name fill and the final expansion have the very same encoding. -/
def streamAddr (d : Config) (key : Bytes) : Address :=
  ⟨.shake, finish (rate d.p) 0x1f key⟩

/-- One 64-byte prefix of each consecutive full rate block. -/
def blocks (d : Config) (stream : Bytes) (i : Nat) : Bytes :=
  (stream.drop (i * rate d.p)).take 64

/-- Reuse the ordered SCB-04 transcript, including every post-write snapshot. -/
def digestAddr (d : Config) (key buf stream : Bytes) : Address :=
  ⟨.digest, finish (rate d.p) 0x06
    (hashPrefix d.mem key buf (blocks d stream) (lineCount d.mem))⟩

/-- Each external address determines at most one candidate hidden word.
This projection is defined even for strings outside the internal encoding. -/
def candidate (d : Config) (a : Address) : Bytes :=
  match a.domain with
  | .named => (a.input.drop (align (rate d.p) (headerBytes (rate d.p) d.info)).length).take (width d.p)
  | .digest | .shake => a.input.take (width d.p)

private theorem finish_prefix (r : Nat) (dom : Octet) (x y : Bytes) (w : Nat)
    (hw : x.length = w) : (finish r dom (x ++ y)).take w = x := by
  rw [finish, List.append_assoc, List.take_left' hw]

private theorem key_first (m : Nat) (key buf : Bytes) (f : Nat → Bytes) (n : Nat) :
    ∃ tail : Bytes, hashPrefix m key buf f n = key ++ tail := by
  induction n with
  | zero => exact ⟨[], (List.append_nil key).symm⟩
  | succ n ih =>
    obtain ⟨tail, eq⟩ := ih
    rw [hashPrefix, eq]
    dsimp only
    split <;> simp only [List.append_assoc] <;> exact ⟨_, rfl⟩

/-- A query hitting the named derivation must match the hidden seed. -/
theorem start_candidate (d : Config) (seed : Bytes) (h : seed.length = width d.p) :
    candidate d (startAddr d seed) = seed := by
  simp only [candidate, startAddr, initBytes, List.drop_left, finish, List.take_left' h]

/-- The same projection works for all SHAKE uses, including longer reads. -/
theorem stream_candidate (d : Config) (key : Bytes) (h : key.length = width d.p) :
    candidate d (streamAddr d key) = key := by
  simp only [candidate, streamAddr, finish, List.take_left' h]

/-- The first field of the SHA3 message is the entire active key. -/
theorem digest_candidate (d : Config) (key buf stream : Bytes) (h : key.length = width d.p) :
    candidate d (digestAddr d key buf stream) = key := by
  obtain ⟨tail, eq⟩ := key_first d.mem key buf (blocks d stream) (lineCount d.mem)
  simp only [candidate, digestAddr, eq]
  exact finish_prefix _ _ _ _ _ h

/-- A complete stream supplies all requested 64-byte line values. -/
theorem block_size (d : Config) (stream : Bytes) (h : fillSize d ≤ stream.length)
    (i : Nat) (hi : i < lineCount d.mem) : (blocks d stream i).length = 64 := by
  have bound := Nat.le_trans (Nat.mul_le_mul_right (rate d.p) hi) h
  rw [Nat.succ_mul] at bound
  have rate_ok : 64 ≤ rate d.p := by cases d.p <;> decide
  rw [blocks, List.length_take, List.length_drop, Nat.min_eq_left (by omega)]

end QRCS.SCB.Ideal
