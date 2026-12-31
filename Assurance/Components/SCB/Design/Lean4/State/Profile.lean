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

import Transcript

/-! SCB-01. Both profiles, size_t models, byte spans and public guards. -/

set_option autoImplicit false
namespace QRCS.SCB

/-- SCB-512 uses the QSC extended XOF rate. -/
inductive Profile where
  | p256
  | p512
  deriving DecidableEq

/-- Live bytes of the fixed 64-byte cache. -/
def width : Profile → Nat
  | .p256 => 32
  | .p512 => 64

/-- Absorption and squeeze rate in bytes. -/
def rate : Profile → Nat
  | .p256 => 136
  | .p512 => 72

/-- Seed-length dispatch before reading the seed. -/
def choose (n : Nat) : Option Profile :=
  if n = 64 then some .p512 else if n = 32 then some .p256 else none

theorem choose_iff (n : Nat) (p : Profile) :
    choose n = some p ↔ n = width p := by
  cases p <;> unfold choose width <;> split <;> simp_all
  all_goals split <;> simp_all

/-- SHA3 output length and the active cache width agree for each rate. -/
theorem sizes (p : Profile) :
    0 < rate p ∧ rate p ≤ 200 ∧ width p < rate p ∧
    width p ≤ 64 ∧ (200 - rate p) / 2 = width p := by
  cases p <;> decide

/-- The caller's size_t width. -/
inductive Host where
  | w32
  | w64

/-- Largest representable length. -/
def limit : Host → Nat
  | .w32 => 2^32 - 1
  | .w64 => 2^64 - 1

/-- An optional readable buffer and the requested byte count. A null
address supplies zero readable bytes. Extra bytes are never absorbed. -/
structure Span where
  ptr : Option Bytes
  len : Nat

def Span.data (x : Span) : Bytes := (x.ptr.getD []).take x.len

abbrev readable (x : Span) : Prop := x.len ≤ (x.ptr.getD []).length

theorem read_length (x : Span) (h : readable x) : x.data.length = x.len := by
  rw [Span.data, List.length_take, Nat.min_eq_left h]

/-- Public parameters accepted at both entry points. -/
abbrev costs (c m : Nat) : Prop := 1 ≤ c ∧ c ≤ 1000 ∧ 1 ≤ m ∧ m ≤ 128

/-- The personalization conversion from bytes to bits must fit size_t. -/
abbrev permitted (w : Host) (seed info : Span) (c m : Nat) : Prop :=
  readable seed ∧ readable info ∧ info.len ≤ limit w / 8 ∧ costs c m

/-- Validate the initialization arguments and select the rate and width. -/
def selectProfile (w : Host) (seed info : Span) (c m : Nat) : Option Profile :=
  if permitted w seed info c m then choose seed.len else none

theorem selected (w : Host) (seed info : Span) (c m : Nat) (p : Profile) :
    selectProfile w seed info c m = some p ↔
      seed.len = width p ∧ permitted w seed info c m := by
  unfold selectProfile
  split
  · next h => exact ⟨fun g => ⟨(choose_iff _ _).mp g, h⟩, fun g => (choose_iff _ _).mpr g.1⟩
  · next h => simp [h]

/-- The encoded bit count fits the selected host, including the maximum. -/
theorem bit_count (w : Host) (x : Span) (h : readable x) (hx : x.len ≤ limit w / 8) :
    x.data.length * 8 ≤ limit w ∧ x.data.length * 8 < 2^64 := by
  rw [read_length x h]
  have small : limit w < 2^64 := by cases w <;> decide
  omega

/-- The size check on each host is tight. -/
theorem info_guard (w : Host) (n : Nat) : n ≤ limit w / 8 ↔ n * 8 ≤ limit w := by
  omega

end QRCS.SCB
