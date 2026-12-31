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

import AuthPoint

/-!
QMAC-05. A single independent coin tape fixes one adaptive interaction
tree. Each leaf either stops or has already reached the first fresh success.
-/

set_option autoImplicit false
open scoped Classical
namespace QRCS.QMAC.Auth
noncomputable section

/-- The two output blocks of the joint derivation, in H then F order. -/
abbrev Pair := Block × Block

/-- Nonce and public customization. Each label names a distinct input. -/
abbrev Inputs (I : Type) := I ↪ (Block × Bytes)

/-- One stable pair per input for the entire experiment. -/
abbrev Table (I : Type) := I → Pair

/-- One disclosed message and full tag at most, indexed by derivation input. -/
abbrev History (I : Type) := I → Option (Bytes × Block)

instance finiteBlock : Finite Block :=
  Nat.finite_of_card_ne_zero (by rw [block_count]; exact pow_ne_zero _ (by decide))

instance inhabitedBlock : Inhabited Block := ⟨zeroBlock⟩

variable {I : Type} {d : ℕ}

/-- The first tagging call for a nonce consumes it for every customization. -/
def unused (u : Inputs I) (s : History I) (i : I) : Prop :=
  ∀ j, (u j).1 = (u i).1 → s j = none

/-- Log only disclosed tags. Verification does not issue a new tag. -/
def record (s : History I) (i : I) (m : Bytes) (t : Block) : History I :=
  Function.update s i (some (m, t))

/-- Full classical response trees allow later choices to depend on all
earlier responses. The transcript is public and the secret table is hidden. -/
inductive Plan (I : Type) (d : ℕ) where
  | stop
  | issue (i : I) (m : Bytes) (ok : valid d m) (next : Block → Plan I d)
  | check (i : I) (m : Bytes) (t : Block) (ok : valid d m) (next : Bool → Plan I d)

/-- Worst-case query budgets on every possible response path. -/
inductive Budget : ℕ → ℕ → Plan I d → Prop where
  | stop {q v : ℕ} : Budget q v .stop
  | issue {q v : ℕ} {i : I} {m : Bytes} {ok : valid d m} {next : Block → Plan I d}
      (branches : ∀ t, Budget q v (next t)) : Budget (q + 1) v (.issue i m ok next)
  | check {q v : ℕ} {i : I} {m : Bytes} {t : Block} {ok : valid d m} {next : Bool → Plan I d}
      (branches : ∀ b, Budget q v (next b)) : Budget q (v + 1) (.check i m t ok next)

/-- A reused tagging nonce aborts the experiment. An exact replay receives
true but earns no success. A fresh full match terminates with success.
A failed check returns false and permits an adaptive continuation. -/
def wins (u : Inputs I) (T : Table I) : History I → Plan I d → Prop
  | _, .stop => False
  | s, .issue i m _ next =>
    if unused u s i then
      let t := tag (T i) m
      wins u T (record s i m t) (next t)
    else False
  | s, .check i m t _ next =>
    if s i = some (m, t) then wins u T s (next true)
    else tag (T i) m = t ∨ wins u T s (next false)

/-- Sample from an empty transcript. -/
def firstFresh (u : Inputs I) (a : Plan I d) (T : Table I) : Prop :=
  wins u T (fun _ => none) a

end
end QRCS.QMAC.Auth
