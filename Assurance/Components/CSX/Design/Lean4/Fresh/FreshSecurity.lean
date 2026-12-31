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

import FreshBridge
import FreshProfiles

/-! QSA-LEAN-04. CSX-05, fresh-context conditional security. -/

set_option autoImplicit false
namespace QRCS.CSX
open Counter Record Fresh

/-- A single uniform master key, fresh contexts with a public schedule,
and the specified primitive bounds yield the three quantitative conclusions.
The real block and tag tests use the exact CSX slices and framing. -/
theorem freshSecurity :
    (∀ (p : Profile) (e : Family) (d : Domain) (m : Master p),
        let s := seed p e d m
        s = e.expand e.perm ⟨72, m, KeyModel.effectiveName d.info, []⟩ ∧
        joint p e d m = (Pinned.atOffset s 0, Pinned.atOffset s 72) ∧
        blockOracle p (joint p e d m).1 = pad p s) ∧
    (∀ (h : Header) (ct : Bytes),
      (encoded h ct).length = volume h ct.length) ∧
    (∀ (L : ℕ) (p : Profile) (d : Domain) (h g : Header) (x y : Bytes),
      Legal p d h x.length →
      Legal p d g y.length →
      volume h x.length ≤ L →
      volume g y.length ≤ L →
      (location L h x = location L g y ↔ h = g ∧ x = y)) ∧
    (∀ {L : ℕ} {p : Profile} (F : Oracle L p) (s : List (Addr L)) (i : Addr L) (t : Tag p),
      (i ∉ s ∧ F i = t) ↔ ((i,t) ∉ s.map (fun j => (j,F j)) ∧ F i = t)) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : Header) (ct : Bytes) (a : Peer),
      a.host = d.host →
      Legal p d h ct.length →
        let k := freshSuite p e d m
        let z := freshState p e d m h
        (∀ u : Context, ∀ x ∈ h.aad, allowed k a u (.aad x) = true) ∧
          Live k z ∧ allowed k a z (.chunk ct true) = true) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : Header) (ct : Bytes) (L : ℕ),
      volume h ct.length ≤ L →
      List.ofFn (tagOracle p e (joint p e d m).2 (location L h ct)) =
          expectedCode (freshSuite p e d m) (freshState p e d m h) ct) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : Header) (msg : Bytes) (L : ℕ) (a : Peer),
      a.host = d.host →
      Legal p d h msg.length →
      volume h msg.length ≤ L →
        let k := freshSuite p e d m
        let z := freshState p e d m h
        let ct := crypt (blockOracle p (joint p e d m).1) h.nonce msg
        let code := tagOracle p e (joint p e d m).2 (location L h ct)
        send k a z (.chunk msg true) =
          some (⟨.chunk ct true, List.ofFn code⟩, move k z (.chunk ct true))) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : Header) (ct : Bytes) (t : Tag p) (L : ℕ)
      (a : Peer),
      a.host = d.host →
      Legal p d h ct.length →
      volume h ct.length ≤ L →
        let k := freshSuite p e d m
        let z := freshState p e d m h
        let code := tagOracle p e (joint p e d m).2 (location L h ct)
        let r := receive k a z ⟨.chunk ct true, List.ofFn t⟩
        (r = .disposed ↔ t ≠ code) ∧
          (t = code → deliver [] r = (crypt (blockOracle p (joint p e d m).1) h.nonce ct, []))) ∧
    (∀ (σ : ℕ) (b : Bool) (a : Script),
      Distinct σ [] a →
      prob (fun F : StreamTable => runScript (streamAt F) b a = true) =
          prob (fun t : Fin σ → Block => see (streamAt t) b 0 (erase a) = true)) ∧
    (∀ (σ : ℕ) (a : View),
      FitsPad σ a →
      prob (fun u : Fin σ → Block => see (streamAt u) true 0 a = true) =
        prob (fun u : Fin σ → Block => see (streamAt u) false 0 a = true)) ∧
    (∀ {I T : Type} [Finite I] [Finite T] [Nonempty T] (v : ℕ) (a : Audit I T),
      Attempts v a →
      prob (fun F : I → T => hit F [] a) ≤ (v : ℚ) / Nat.card T) ∧
    (∀ (p : Profile) (w : Fuel) (a : Audit (Addr w.bytes) (Tag p)),
      Attempts w.checks a →
      prob (fun F : Oracle w.bytes p => hit F [] a) ≤ guessCost p w.checks) ∧
    (∀ (σ : ℕ) (s : Ledger) (a : Script) (P : ℕ → Block) (b : Bool),
      Distinct σ s a →
      (scriptTrace P b a).Nodup ∧ (scriptTrace P b a).length ≤ σ ∧
          ∀ k ∈ scriptTrace P b a, k < 2^128) ∧
    (∀ {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Oracle L p) (b : Bool) (s : List (Addr L)) (a : Plan p),
      play P F b false s a = runScript P b (script F a)) ∧
    (∀ {L : ℕ} {p : Profile} (F : Oracle L p) (d : Domain) (w : Fuel) (s : Ledger) (a : Plan p),
      Safe p d w s a →
      Distinct w.blocks s (script F a)) ∧
    (∀ {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Oracle L p) (b : Bool) (s : List (Addr L)) (a : Plan p),
      first P F b s a ↔ hit F s (audit L P b a)) ∧
    (∀ {p : Profile} (L : ℕ) (P : ℕ → Block) (b : Bool) (d : Domain) (w : Fuel) (s : Ledger) (a : Plan p),
      w.bytes ≤ L →
      Safe p d w s a →
      AuditBudget (p := p) w.issues w.checks w.bytes (audit L P b a)) ∧
    (∀ {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Oracle L p) (b : Bool) (s : List (Addr L)) (a : Plan p),
      ¬first P F b s a → play P F b true s a = play P F b false s a) ∧
    (∀ (p : Profile) (d : Domain) (r : Price) (w : Fuel) (s : Ledger) (a : Plan p),
      Safe p d w s a →
      Affordable r (workLimit r w) a) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (w : Fuel) (a : Plan p) (live : Bool),
      correct p e d w a live =
          (realGuess p e d w a true live + (1 - realGuess p e d w a false live)) / 2) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (w : Fuel) (r : Price) (c : Class p w) (g : Gaps) (a : Plan
      p) (b : Bool),
      DomainOK p d w →
      Safe p d w [] a →
      Covered p e w r c a →
      Premises p e d w r c g →
      |realGuess p e d w a b false - baseline p e w a| ≤ privacyCost w g) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (w : Fuel) (r : Price) (c : Class p w) (g : Gaps) (a : Plan
      p) (b : Bool),
      Safe p d w [] a →
      Covered p e w r c a →
      Premises p e d w r c g →
      realAccept p e d w a b ≤ integrityCost p w g) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (w : Fuel) (a : Plan p) (b : Bool),
      |realGuess p e d w a b true - realGuess p e d w a b false| ≤ realAccept p e d w a b) ∧
    (∀ (p : Profile),
      DomainOK p demoDomain demoFuel ∧ Safe p demoDomain demoFuel [] (demo p)) ∧
    (∀ (_p : Profile) (x y : Bytes),
      x.length = 1 →
      y.length = 1 →
      location demoFuel.bytes (demoHeader 2) y ∉
          [location demoFuel.bytes (demoHeader 1) y, location demoFuel.bytes (demoHeader 0) x]) ∧
    (∀ (p : Profile),
      (1/1000 : ℚ) + 1/1000 +
          (1/1000 + 1/1000 + (demoFuel.checks : ℚ) / 2^(8 * tagBytes p)) < 1/2) ∧
    (∀ (p : Profile) (e : Family) (r : Price),
        let c := unrestricted p demoFuel
        DomainOK p demoDomain demoFuel ∧ Safe p demoDomain demoFuel [] (demo p) ∧
          Covered p e demoFuel r c (demo p) ∧
          Premises p e demoDomain demoFuel r c ⟨1, 1, 1⟩) ∧
    (Pinned.rounds .csx20 = 20 ∧ Pinned.rounds .csx40 = 40 ∧
      ProfileResult .csx20 ∧ ProfileResult .csx40) ∧
    (∀ {C : Type} [Finite C] [Nonempty C] (p : Profile) (e : Family) (d : Domain)
      (w : Fuel) (r : Price) (c : Class p w) (g : Gaps) (A : C → Plan p),
      DomainOK p d w → (∀ x, Safe p d w [] (A x)) →
      (∀ x, Covered p e w r c (A x)) → Premises p e d w r c g →
      let privacy := g.derivation + g.stream
      let auth := g.derivation + g.tag + (w.checks : ℚ) / 2^512
      (∀ x, Affordable r (workLimit r w) (A x)) ∧
      advantage p e d w A false ≤ min (1/2) privacy ∧
      (∀ b, integrity p e d w A b ≤ min 1 auth) ∧
      advantage p e d w A true ≤ min (1/2) (privacy + auth)) := by
  exact ⟨@joint_exact, @encoded_length, @identity_iff, @fresh_pair, @fresh_allowed, @fresh_tag,
    @fresh_send, @fresh_receive, @table_law, @blind, @ideal_auth, @ideal_limit,
    (fun σ s a P b ok => trace_distinct σ s a ok P b), @script_eq, @distinct_script, @first_eq, @audit_budget, @coupled,
    @cost_bound, @fair_correct, @hide_step, @auth_step, @compose_step, @demo_safe,
    @demo_fresh, @informative, @consistent, @profiles, @security⟩

end QRCS.CSX
