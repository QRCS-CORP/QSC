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

import SeedRun

/-!
SCB-05. The output has the requested length on every sampled tape.
This includes repeated SHAKE inputs and other exceptional events.
-/

set_option autoImplicit false
namespace QRCS.SCB.Ideal

/-- Every SHAKE lookup with a full proposal returns a full stream. -/
private def FullStreams (d : Config) (T : Table) : Prop :=
  ∀ a : Address, a.domain = .shake → ∀ row : Bytes, row.length = spanSize d →
    (answer T a row).length = spanSize d

/-- A fresh SHAKE proposal has full length. A repeated call keeps the old
stream. The named and digest rows cannot change the SHAKE domain. -/
private theorem full_install (d : Config) (T : Table) (a : Address) (row : Bytes)
    (full : FullStreams d T) (sized : a.domain = .shake → row.length = spanSize d) :
    FullStreams d (install T a row) := by
  intro b hb y hy
  by_cases eq : b = a
  · subst b
    rw [repeated]
    exact full a hb row (sized hb)
  · rw [answer, install, ite_eq_right eq]
    exact full b hb y hy

/-- One independent proposal is available per fill, even if it is discarded
because a previous fill supplied the same SHAKE address. -/
private theorem chain_length (d : Config) (Y : Bytes) (T : Table) (key buf : Bytes)
    (fills rest : List Bytes) (hy : Y.length = spanSize d)
    (full : FullStreams d T) (hf : fills.length = rest.length)
    (hw : ∀ x ∈ fills, x.length = spanSize d) :
    (chain d Y T key buf fills rest).output.length = d.n := by
  induction rest generalizing T key buf fills with
  | nil =>
    have bound : d.n ≤ spanSize d := by unfold spanSize; omega
    rw [chain]
    dsimp only
    rw [List.length_take, full (streamAddr d key) rfl Y hy, Nat.min_eq_left bound]
  | cons next rest ih =>
    cases fills with
    | nil => simp at hf
    | cons row rows =>
      have ha := full_install d T (streamAddr d key) row full
        (fun _ => hw row List.mem_cons_self)
      have hb := full_install d _ (digestAddr d key buf (answer T (streamAddr d key) row))
        next ha (by intro h; cases h)
      rw [chain]
      exact ih _ _ _ rows hb (Nat.succ.inj hf) (List.forall_mem_cons.mp hw).2

/-- The real challenge always has length n, with no freshness condition. -/
theorem seeded_length (d : Config) (Y trailer : Bytes) (fills xs : List Bytes)
    (hy : Y.length = spanSize d) (hf : fills.length = d.cpu)
    (hw : ∀ x ∈ fills, x.length = spanSize d) (hs : xs.length = d.cpu + 2) :
    (seeded d Y trailer fills xs).output.length = d.n := by
  match xs with
  | [] => simp at hs
  | [_] => simp at hs
  | seed :: first :: rest =>
    have full : FullStreams d emptyTable := fun _ _ _ h => h
    have start := full_install d emptyTable (startAddr d seed) (first ++ trailer) full
      (by intro h; cases h)
    rw [seeded]
    exact chain_length d Y _ _ _ fills rest hy start
      (hf.trans (Nat.succ.inj (Nat.succ.inj hs)).symm) hw

end QRCS.SCB.Ideal
