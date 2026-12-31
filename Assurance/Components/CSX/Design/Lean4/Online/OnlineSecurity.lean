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

import OnlinePermit
import OnlineCounts
import OnlineProfiles

/-! QSA-LEAN-04. CSX-06, retained-state conditional security. -/
set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.CSX
open Counter Record Fresh Online

/-- Conditional privacy and first fresh acceptance for a fixed schedule
of CSX calls. Successful checkpoints retain the squeezed state. The online
premise covers full histories under the shared public permutation. -/
theorem onlineSecurity :
    (∀ (L : ℕ) (h g : History),
      h.nonce < 2^128 →
      mass h ≤ L →
      g.nonce < 2^128 →
      mass g ≤ L →
      (index L h = index L g ↔ h = g)) ∧
    (∀ (h : History) (x : Bytes) (q : Bool),
      mass (extend h (.chunk x q)) = bill h x.length q) ∧
    (∀ (L : ℕ) (h : History) (x : Bytes) (q : Bool),
      h.nonce < 2^128 →
      bill h x.length q ≤ L →
      (addr L h x q).val = extend h (.chunk x q)) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : History),
        let k := keyedSuite p e d m
        chainState p e (joint p e d m).2 h = replay k (start k (keyed e) h.nonce) h.calls) ∧
    (∀ (p : Profile) (e : Family) (key : MacKey p) (s : Stream) (h : History) (xs : List Event),
      chainState p e key ⟨h.nonce,h.calls ++ xs⟩ =
          replay ⟨p,s,e.perm⟩ (chainState p e key h) xs) ∧
    (∀ (p : Profile) (e : Family) (key : MacKey p) (s : Stream) (h : History) (x : Event),
      chainState p e key (extend h x) = move ⟨p,s,e.perm⟩ (chainState p e key h) x) ∧
    (∀ (p : Profile) (e : Family) (key : MacKey p) (h : History),
      (chainState p e key h).cur = cursor h ∧
        (chainState p e key h).mac.buf.length < rate p) ∧
    (∀ (p : Profile) (e : Family) (key : MacKey p) (s : Stream) (h : History) (ct : Bytes) (L : ℕ),
      h.nonce < 2^128 →
      mass (extend h (.chunk ct true)) ≤ L →
        let k : Suite := ⟨p,s,e.perm⟩
        let z := chainState p e key h
        let x := Event.chunk ct true
        let v := retained p e.perm (absorb k z x)
        chainState p e key (extend h x) = ⟨stepCursor (cursor h) x, ⟨v, []⟩⟩ ∧
        List.ofFn (chainTag p e key (index L (extend h x))) = expectedCode k z ct) ∧
    (∀ (p : Profile) (e : Family) (d : Rules) (m : Master p) (h : History) (a b : Peer) (ct : Bytes) (q :
      Bool),
      a.host = d.host →
      b.host = d.host →
      LegalCall p d h ct.length q →
        let k := keyedSuite p e (context d) m
        let z := chainState p e (joint p e (context d) m).2 h
        PathOK k a b (start k (keyed e) h.nonce) h.calls ∧
        Live k z ∧ allowed k a z (.chunk ct q) = true ∧ allowed k b z (.chunk ct q) = true) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : History) (a : Peer) (msg : Bytes) (q :
      Bool) (L : ℕ),
      h.nonce < 2^128 →
      allowed (keyedSuite p e d m) a (chainState p e (joint p e d m).2 h)
      (.chunk msg q) = true →
      mass (extend h (.chunk msg q)) ≤ L →
        let k := keyedSuite p e d m
        let keys := joint p e d m
        let z := chainState p e keys.2 h
        let ct := crypt (blockOracle p keys.1) (cursor h).nonce msg
        let x := Event.chunk ct q
        let code := if q then List.ofFn (chainTag p e keys.2 (index L (extend h x))) else []
        send k a z (.chunk msg q) =
          some (⟨x,code⟩, chainState p e keys.2 (extend h x))) ∧
    (∀ (p : Profile) (e : Family) (d : Domain) (m : Master p) (h : History) (a : Peer) (ct held old :
      Bytes) (t : Tag p) (L : ℕ),
      h.nonce < 2^128 →
      mass (extend h (.chunk ct true)) ≤ L →
      allowed (keyedSuite p e d m) a (chainState p e (joint p e d m).2 h)
      (.chunk ct true) = true →
        let k := keyedSuite p e d m
        let keys := joint p e d m
        let z := chainState p e keys.2 h
        let g := extend h (.chunk ct true)
        let code := chainTag p e keys.2 (index L g)
        let msg := crypt (blockOracle p keys.1) (cursor h).nonce ct
        let r := receive k a z ⟨.chunk ct true, List.ofFn t⟩
        (t = code → r = .ok (.chunk msg true) (chainState p e keys.2 g) ∧
          deliver held r = (held ++ msg, [])) ∧
        (t ≠ code → r = .disposed ∧ written old r = old ∧ deliver held r = ([], []))) ∧
    (∀ (s : Book) (h : History) (x : Bytes) (q : Bool),
      atTip s h →
      (s.sent h.nonce).length < ((afterIssue s h x q).sent h.nonce).length ∧
        (afterIssue s h x q).sent h.nonce = h.calls ++ [Event.chunk x q]) ∧
    (∀ (s : Book) (h g : History),
      h.nonce = g.nonce →
      ¬authorized (afterCheck s h) g) ∧
    (∀ (p : Profile) (d : Rules) (i j : History),
      Checkpoint p d i →
      Checkpoint p d j →
      i.nonce = j.nonce →
      i.calls.length = j.calls.length →
      (transcript ⟨i.nonce,0⟩ i.calls = transcript ⟨j.nonce,0⟩ j.calls ↔ i = j)) ∧
    (∀ {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Table L p) (d : Rules) (w : Fuel) (s : Book) (a : Tree p)
      (b : Bool),
      Admitted p d w s a →
      observe P F b a = runScript P b (blockTree F a)) ∧
    (∀ {L : ℕ} {p : Profile} (F : Table L p) (d : Rules) (w : Fuel) (s : Book) (a : Tree p),
      Admitted p d w s a →
      Distinct w.blocks s.ranges (blockTree F a)) ∧
    (∀ {L : ℕ} {p : Profile} (F : Table L p) (P : ℕ → Block) (d : Rules) (w : Fuel) (a : Tree p) (b : Bool),
      Admitted p d w initial a →
        let tr := scriptTrace P b (blockTree F a)
        tr.Nodup ∧ tr.length ≤ w.blocks ∧ ∀ k ∈ tr, k < 2^128) ∧
    (∀ {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Table L p) (b : Bool) (seen : List (Node L)) (a : Tree p),
      (accepted P F b seen a ↔ hit F seen (onlineTest L P b a))) ∧
    (∀ {p : Profile} (L : ℕ) (P : ℕ → Block) (b : Bool) (d : Rules) (w : Fuel) (s : Book) (a : Tree p) (R :
      ℕ),
      w.bytes ≤ L →
      w.bytes ≤ R →
      Admitted p d w s a →
      Budget (p := p) d w.issues w.checks R s.issued (onlineTest L P b a)) ∧
    (∀ {L : ℕ} {p : Profile} (P : ℕ → Block) (F : Table L p) (b : Bool) (d : Rules) (w : Fuel) (a : Tree p),
      w.bytes ≤ L →
      Admitted p d w initial a →
      (accepted P F b [] a ↔ matchesTag F (onlineTest L P b a))) ∧
    (∀ {L : ℕ} {p : Profile} (d : Rules) (h v bytes : ℕ) (a : Audit (Node L) (Tag p)),
      Budget (p := p) d h v bytes [] a →
      prob (fun F : Table L p => hit F [] a) ≤ (v : ℚ) / 2^(8 * tagBytes p)) ∧
    (∀ (p : Profile) (d : Rules) (r : Price) (w : Fuel) (a : Tree p),
      Admitted p d w initial a →
      timeLimit r w = r.setup + (w.time + w.blocks * r.block +
          (w.issues + w.checks) * r.record + w.bytes * r.byte) ∧
        Pays r (timeLimit r w - r.setup) a) ∧
    (∀ (p : Profile) (e : Family) (d : Rules) (w : Fuel) (a : Tree p),
      success p e d w a =
          (guessRate p e d w a true + (1 - guessRate p e d w a false)) / 2) ∧
    (∀ (p : Profile) (e : Family) (d : Rules) (w : Fuel) (r : Price) (c : Tests p w) (g : Loss) (a : Tree
      p) (b : Bool),
      Parameters p d w →
      Admitted p d w initial a →
      Covers p e w r c a →
      Hypotheses p e d w r c g →
      |guessRate p e d w a b - referenceRate p e w a| ≤ privacyLoss w g) ∧
    (∀ (p : Profile) (e : Family) (d : Rules) (w : Fuel) (r : Price) (c : Tests p w) (g : Loss) (a : Tree
      p) (b : Bool),
      Admitted p d w initial a →
      Covers p e w r c a →
      Hypotheses p e d w r c g →
      acceptRate p e d w a b ≤ authLoss p w g) ∧
    (∀ {p : Profile} (P : ℕ → Block) (d : Rules) (w : Fuel) (a : Tree p) (F : Table w.bytes p) (b : Bool),
      Admitted p d w initial a →
        let u := usage F (onlineTest w.bytes P b a)
        u.genuine ≤ w.issues ∧ u.attempts ≤ w.checks ∧ u.replayed ≤ w.bytes ∧
          u.genuine + u.attempts ≤ w.issues + w.checks ∧
          u.success.toNat ≤ u.attempts ∧ (u.success = true ↔ accepted P F b [] a)) ∧
    (∀ (p : Profile) (t : Tag p),
      Parameters p sampleRules sampleFuel ∧
        Admitted p sampleRules sampleFuel initial (twoCheckpoints p t)) ∧
    (∀ (x : Bytes),
      x.length = 1 →
      cursor (nextCall x) = ⟨1,1⟩ ∧
        mass (nextCall x) = 26 ∧
        bill rootCall 1 true = 26 ∧ bill (nextCall x) 1 true = 52 ∧
        debit (disclose (disclose sampleFuel 1 1 (bill rootCall 1 true) true)
            1 1 (bill (nextCall x) 1 true) true) 1 (bill (nextCall x) 1 true) =
          ⟨0,0,0,0,2⟩) ∧
    (∀ (p : Profile) (P : ℕ → Block) (F : Table sampleFuel.bytes p) (b : Bool) (t : Tag p),
        let x := crypt P 0 (choose b [1] [2])
        let y := crypt P (cursor (nextCall x)).nonce (choose b [3] [4])
        accepted P F b [] (twoCheckpoints p t) ↔
          F (addr sampleFuel.bytes (nextCall x) (alternative y) true) = t) ∧
    (∀ (p : Profile) (P : ℕ → Block) (b : Bool),
        let a := twoCheckpoints p (fun _ => 0)
        accepted P (L := sampleFuel.bytes) (fun _ _ => 0) b [] a ∧
        ¬accepted P (L := sampleFuel.bytes) (fun _ _ => 1) b [] a) ∧
    (∀ (p : Profile) (P : ℕ → Block) (b : Bool) (t : Tag p),
      prob (fun F : Table sampleFuel.bytes p => accepted P F b [] (twoCheckpoints p t)) =
          1 / 2^512) ∧
    (∀ (p : Profile),
      (1/1000 : ℚ) + 1/1000 < 1/2 ∧
          (1/1000 : ℚ) + 1/1000 + (sampleFuel.checks : ℚ) / 2^(8 * tagBytes p) < 1) ∧
    (∀ (p : Profile) (e : Family) (r : Price) (t : Tag p),
        let c := allTests p sampleFuel
        Parameters p sampleRules sampleFuel ∧
        Admitted p sampleRules sampleFuel initial (twoCheckpoints p t) ∧
        Covers p e sampleFuel r c (twoCheckpoints p t) ∧
        Hypotheses p e sampleRules sampleFuel r c ⟨1,1,1⟩) ∧
    (Pinned.rounds .csx20 = 20 ∧ Pinned.rounds .csx40 = 40 ∧
      ProfileResult .csx20 ∧ ProfileResult .csx40) ∧
    (∀ {C : Type} [Finite C] [Nonempty C] (p : Profile) (e : Family) (d : Rules)
      (w : Fuel) (r : Price) (c : Tests p w) (g : Loss) (A : C → Tree p),
      Parameters p d w → (∀ x, Admitted p d w initial (A x)) →
      (∀ x, Covers p e w r c (A x)) → Hypotheses p e d w r c g →
      let U := g.derivation + g.stream
      let J := g.derivation + g.online + (w.checks : ℚ) / 2^512
      (∀ x, Pays r (workLimit r w) (A x)) ∧
      privacy p e d w A ≤ min (1/2) U ∧
      (∀ b, forgery p e d w A b ≤ min 1 J)) := by
  exact ⟨@index_injective, @bill_exact, @recover, @chain_start, @chain_concat, @chain_resume,
    @chain_context, @chain_squeeze, @chain_permitted, @chain_send, @chain_receive,
    @sender_progress, @closed_forever, @same_slot, @script_same, @script_distinct,
    @charged_trace, @online_same, @online_budget, @verification_exact, @online_ideal,
    @total_budget, @fair_success, @privacy_step, @accept_step, @actual_counts,
    @sample_safe, @sample_usage, @sample_outcome, @sample_branches, @sample_exact,
    @sample_informative, @consistent, @profiles, @online_bounds⟩

end QRCS.CSX
