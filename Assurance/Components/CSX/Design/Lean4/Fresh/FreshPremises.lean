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

import FreshCost
import FreshAudit
import FreshView
import FreshProduct
import FreshTable

/-! CSX-05. Primitive games and the concrete tests to which the gaps apply.
All experiments use the same fixed public environment and one profile. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.CSX.Fresh
open QRCS.CSX.Counter QRCS.CSX.Record
noncomputable section

instance addressFinite (L : ℕ) : Finite (Addr L) := by
  let := Fintype.ofFinite Byte
  let : Fintype (Addr L) := by unfold Addr Word; infer_instance
  exact Finite.of_fintype _

def guessCost (p : Profile) (v : ℕ) : ℚ := (v : ℚ) / 2^(8 * tagBytes p)

structure Gaps where
  derivation : ℚ
  stream : ℚ
  tag : ℚ

def privacyCost (_w : Fuel) (g : Gaps) :=
  g.derivation + g.stream

def integrityCost (p : Profile) (w : Fuel) (g : Gaps) :=
  g.derivation + g.tag + guessCost p w.checks

/-- Class membership is explicit. This permits computational assumptions
without giving the strategy access to any secret or unbounded computation. -/
structure Class (p : Profile) (w : Fuel) where
  kdf : ℕ → (Keys p → Prop) → Prop
  block : ℕ → Bool → Script → Prop
  mac : ℕ → Audit (Addr w.bytes) (Tag p) → Prop

def kdfGap (p : Profile) (e : Family) (d : Domain) (test : Keys p → Prop) : ℚ :=
  |prob (fun m : Master p => test (joint p e d m)) - prob test|

/-- Compare the keyed post-feed-forward stream with one random function
from 128-bit counters to 128-byte blocks. Output collisions are allowed. -/
def streamGap (p : Profile) (b : Bool) (a : Script) : ℚ :=
  |prob (fun key : RoundKeys p => runScript (blockOracle p key) b a = true) -
    prob (fun F : StreamTable => runScript (streamAt F) b a = true)|

def macGap (p : Profile) (e : Family) (L : ℕ) (a : Audit (Addr L) (Tag p)) : ℚ :=
  |prob (fun key : MacKey p => hit (tagOracle p e key) [] a) -
    prob (fun F : Oracle L p => hit F [] a)|

/-- The three computational premises refer only to primitive tests. -/
structure Premises (p : Profile) (e : Family) (d : Domain) (w : Fuel)
    (r : Price) (c : Class p w) (g : Gaps) : Prop where
  nonnegative : 0 ≤ g.derivation ∧ 0 ≤ g.stream ∧ 0 ≤ g.tag
  jointBound : ∀ test, c.kdf (timeLimit r w) test → kdfGap p e d test ≤ g.derivation
  streamBound : w.blocks ≤ 2^128 → ∀ bit a, c.block (timeLimit r w) bit a → Distinct w.blocks [] a →
    streamGap p bit a ≤ g.stream
  macBound : ∀ a, c.mac (timeLimit r w) a →
    AuditBudget (p := p) w.issues w.checks w.bytes a → macGap p e w.bytes a ≤ g.tag

/-- Fixed-bit tests using a single joint derivation reply. -/
def guessTest (p : Profile) (e : Family) (w : Fuel) (a : Plan p) (b live : Bool)
    (k : Keys p) : Prop :=
  play (blockOracle p k.1) (tagOracle p e k.2 (L := w.bytes)) b live [] a = true

def acceptTest (p : Profile) (e : Family) (w : Fuel) (a : Plan p) (b : Bool)
    (k : Keys p) : Prop :=
  first (blockOracle p k.1) (tagOracle p e k.2 (L := w.bytes)) b [] a

def padTest (p : Profile) (e : Family) (w : Fuel) (a : Plan p) (key : MacKey p) :=
  script (tagOracle p e key (L := w.bytes)) a

def tagTest (p : Profile) (w : Fuel) (a : Plan p) (b : Bool) (ks : RoundKeys p) :=
  audit w.bytes (blockOracle p ks) b a

/-- Eligibility must cover both KDF reductions, each locally simulated
companion key, and the stated strategy and simulation cost. -/
structure Covered (p : Profile) (e : Family) (w : Fuel) (r : Price) (c : Class p w)
    (a : Plan p) : Prop where
  hide : ∀ b, c.kdf (timeLimit r w) (guessTest p e w a b false)
  check : ∀ b, c.kdf (timeLimit r w) (acceptTest p e w a b)
  stream : ∀ b key, c.block (timeLimit r w) b (padTest p e w a key)
  tag : ∀ b ks, c.mac (timeLimit r w) (tagTest p w a b ks)

def realGuess (p : Profile) (e : Family) (d : Domain) (w : Fuel)
    (a : Plan p) (b live : Bool) : ℚ :=
  prob (fun m : Master p => guessTest p e w a b live (joint p e d m))

def realAccept (p : Profile) (e : Family) (d : Domain) (w : Fuel)
    (a : Plan p) (b : Bool) : ℚ :=
  prob (fun m : Master p => acceptTest p e w a b (joint p e d m))

def randomAnswer (w : Fuel) (a : Script) (b : Bool) : ℚ :=
  prob (fun t : Fin w.blocks → Block => see (streamAt t) b 0 (erase a) = true)

theorem ideal_limit (p : Profile) (w : Fuel) (a : Audit (Addr w.bytes) (Tag p))
    (cap : Attempts w.checks a) :
    prob (fun F : Oracle w.bytes p => hit F [] a) ≤ guessCost p w.checks := by
  have h := ideal_auth w.checks a cap
  rw [show Nat.card (Tag p) = _ from word_card (tagBytes p), Nat.cast_pow, Nat.cast_ofNat] at h
  exact h

end
end QRCS.CSX.Fresh
