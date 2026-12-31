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

import SeedOracle

/-! SCB-05. Couple adaptive interactions along the ideal transcript. -/

set_option autoImplicit false
namespace QRCS.SCB.Ideal

/-- A match at this address also matches the newly installed answer. -/
private theorem install_match (T U : Table) (x y : Address) (r : Bytes)
    (hx : T x = U x) (hy : T y = U y) :
    install T x r y = install U x r y := by
  simp only [install, answer, hx, hy]

/-- Matching tables along the second play imply the same first play.
The next query is chosen only after seeing the identical earlier reply. -/
theorem same_play (d : Config) (T U : Table) (b : Nat) (rows : List Bytes) (a : Plan)
    (eq : ∀ x ∈ (play d U b rows a).trace, T x.addr = U x.addr) :
    play d T b rows a = play d U b rows a := by
  induction rows generalizing T U b a with
  | nil => cases a <;> simp only [play]
  | cons r rs ih =>
    cases a with
    | stop v => simp only [play]
    | ask x k =>
      by_cases h : legal d b x = true
      · simp only [play, h, ↓reduceIte] at eq ⊢
        have head := eq x List.mem_cons_self
        let next := k ((answer U x.addr r).take x.want)
        have step := ih (install T x.addr r) (install U x.addr r) (b - cost x) next
          (fun y hy => install_match T U _ _ r head (eq y (List.mem_cons_of_mem _ hy)))
        have ans : answer T x.addr r = answer U x.addr r := by rw [answer, answer, head]
        unfold next at step
        rw [ans, step]
      · simp [play, h]

/-- Only one projected word per answered external query. -/
def guesses (d : Config) (v : View) : List Bytes :=
  v.trace.map fun x => candidate d x.addr

/-- A table avoiding those candidates gives exactly the ideal view. -/
theorem play_clear (d : Config) (T : Table) (rows : List Bytes) (a : Plan)
    (h : Clear d T (guesses d (play d emptyTable d.budget rows a))) :
    play d T d.budget rows a = play d emptyTable d.budget rows a := by
  apply same_play
  intro x hx
  exact h x.addr (List.mem_map.mpr ⟨x, hx, rfl⟩)

end QRCS.SCB.Ideal
