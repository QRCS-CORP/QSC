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

import OnlineScript
import OnlineAudit
import OnlineCost

/-! RCS-06. Three separate primitive losses under a common public Keccak family. -/
set_option autoImplicit false
open scoped Classical
namespace QRCS.RCS.Online
open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh
noncomputable section

structure Loss where
  derivation : ℚ
  permutation : ℚ
  online : ℚ

def privacyLoss (w : Fuel) (g : Loss) :=
  g.derivation + g.permutation + switchCost w.blocks

def authLoss (p : Profile) (w : Fuel) (g : Loss) :=
  g.derivation + g.online + guessCost p w.checks

/-- Admissible tests at a time bound. A test of the online primitive has
only the disclosure and guess interface on complete checkpoint histories. -/
structure Tests (p : Profile) (w : Fuel) where
  kdf : ℕ → (Keys p → Prop) → Prop
  block : ℕ → Bool → Script → Prop
  online : ℕ → Audit (Node w.bytes) (Tag p) → Prop

/-- One random MAC key persists for all branches of the experiment. The
comparison uses one constant random table on histories including boundaries. -/
def onlineGap (p : Profile) (e : Family) (L : ℕ) (a : Audit (Node L) (Tag p)) : ℚ :=
  |prob (fun key : MacKey p => hit (chainTag p e key) [] a) -
    prob (fun F : Table L p => hit F [] a)|

structure Hypotheses (p : Profile) (e : Family) (d : Rules) (w : Fuel)
    (r : Price) (c : Tests p w) (g : Loss) : Prop where
  nonnegative : 0 ≤ g.derivation ∧ 0 ≤ g.permutation ∧ 0 ≤ g.online
  jointBound : ∀ test, c.kdf (timeLimit r w) test → kdfGap p e (context d) test ≤ g.derivation
  blockBound : ∀ bit a, c.block (timeLimit r w) bit a → Distinct w.blocks [] a →
    permGap p w.blocks bit a ≤ g.permutation
  onlineBound : ∀ a, c.online (timeLimit r w) a →
    Budget (p := p) d w.issues w.checks w.bytes [] a → onlineGap p e w.bytes a ≤ g.online

def privacyTest (p : Profile) (e : Family) (w : Fuel) (a : Tree p) (b : Bool)
    (k : Keys p) : Prop :=
  observe (blockOracle p k.1) (chainTag p e k.2 (L := w.bytes)) b a = true

def firstTest (p : Profile) (e : Family) (w : Fuel) (a : Tree p) (b : Bool)
    (k : Keys p) : Prop :=
  accepted (blockOracle p k.1) (chainTag p e k.2 (L := w.bytes)) b [] a

def permTest (p : Profile) (e : Family) (w : Fuel) (a : Tree p) (key : MacKey p) :=
  blockTree (chainTag p e key (L := w.bytes)) a

def historyTest (p : Profile) (w : Fuel) (a : Tree p) (b : Bool) (ks : RoundKeys p) :=
  onlineTest w.bytes (blockOracle p ks) b a

/-- Each primitive bound must cover the actual simulations, for either
challenge bit and every independent companion key used in the reduction. -/
structure Covers (p : Profile) (e : Family) (w : Fuel) (r : Price) (c : Tests p w)
    (a : Tree p) : Prop where
  hide : ∀ b, c.kdf (timeLimit r w) (privacyTest p e w a b)
  check : ∀ b, c.kdf (timeLimit r w) (firstTest p e w a b)
  perm : ∀ b key, c.block (timeLimit r w) b (permTest p e w a key)
  tag : ∀ b ks, c.online (timeLimit r w) (historyTest p w a b ks)

def guessRate (p : Profile) (e : Family) (d : Rules) (w : Fuel)
    (a : Tree p) (b : Bool) : ℚ :=
  prob (fun m : Master p => privacyTest p e w a b (joint p e (context d) m))

def acceptRate (p : Profile) (e : Family) (d : Rules) (w : Fuel)
    (a : Tree p) (b : Bool) : ℚ :=
  prob (fun m : Master p => firstTest p e w a b (joint p e (context d) m))

end
end QRCS.RCS.Online
