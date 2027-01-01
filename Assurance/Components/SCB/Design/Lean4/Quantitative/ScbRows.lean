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

import SeededOutput
import QuantitativeBounds

/-! QSA-LEAN-07. The three SCB interfaces at a single fixed environment.
The private pass loop and public adaptive observer reuse the SCB-05 definitions. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.SCB.Quant
open QRCS.SCB.Ideal
open QRCS.Quantitative (Environment Seed seedBytes Usage Budget Prices work Factor
  seedLoss total ceiling)
noncomputable section

def profile : Profile → Seed
  | .p256 => .s256
  | .p512 => .s512

def address (p : Profile) (a : Ideal.Address) : QRCS.Quantitative.Address :=
  match a.domain with
  | .named => .cshake (profile p) (a.input.map UInt8.ofFin)
  | .digest => .sha3 (profile p) (a.input.map UInt8.ofFin)
  | .shake => .shake (profile p) (a.input.map UInt8.ofFin)

private def recover : QRCS.Quantitative.Address → Ideal.Address
  | .cshake _ x => ⟨.named, x.map UInt8.toFin⟩
  | .sha3 _ x => ⟨.digest, x.map UInt8.toFin⟩
  | .shake _ x => ⟨.shake, x.map UInt8.toFin⟩
  | _ => ⟨.named, []⟩

private theorem bytes_back (x : Bytes) : (x.map UInt8.ofFin).map UInt8.toFin = x := by
  induction x with
  | nil => rfl
  | cons b bs ih => exact congrArg (List.cons b) ih

private theorem injective (p : Profile) : Function.Injective (address p) := by
  have inv : Function.LeftInverse recover (address p) := by
    intro a
    obtain ⟨dom, x⟩ := a
    cases dom <;> simp only [address, recover, bytes_back]
  exact inv.injective

def span (d : Config) (a : Ideal.Address) : ℕ :=
  match a.domain with
  | .digest => width d.p
  | _ => spanSize d

/-- Every use of an address reads the same byte sequence. No requested size
or caller role is included in the address. -/
def row (E : Environment) (d : Config) (a : Ideal.Address) : Bytes :=
  List.ofFn fun i : Fin (span d a) => (E (address d.p a) i.val).toFin

def fixed (E : Environment) (d : Config) : Table := fun a => some (row E d a)

private theorem stable (E : Environment) (d : Config) (a : Ideal.Address) (x : Bytes) :
    install (fixed E d) a x = fixed E d := by
  funext b
  exact retained (fixed E d) a b x (row E d b) rfl

private theorem enough (E : Environment) (d : Config) (x : Query) (b : ℕ)
    (hb : b ≤ d.budget) (hx : legal d b x = true) :
    ((row E d x.addr).take x.want).length = x.want := by
  have h := of_decide_eq_true (show decide (cost x ≤ b ∧
    (x.addr.domain = .digest → x.want ≤ width d.p)) = true from hx)
  have hq : x.want ≤ spanSize d := by
    have hc := h.1
    unfold cost at hc
    unfold spanSize
    omega
  rw [List.length_take, row, List.length_ofFn]
  apply Nat.min_eq_left
  cases he : x.addr.domain with
  | named => simpa only [span, he] using hq
  | digest => simpa only [span, he] using h.2 he
  | shake => simpa only [span, he] using hq

/-- On a full table all new proposals are ignored, including the fill
streams and final proposal. Only the number of pass slots is needed. -/
def release (E : Environment) (d : Config) (s : Bytes) : Release :=
  let key := (row E d (startAddr d s)).take (width d.p)
  chain d [] (fixed E d) key (Model.zeroWorkspace d.mem) [] (List.replicate d.cpu [])

private theorem loop (E : Environment) (d : Config) (key buf : Bytes) (rest : List Bytes) :
    (chain d [] (fixed E d) key buf [] rest).table = fixed E d ∧
    (chain d [] (fixed E d) key buf [] rest).output.length = d.n := by
  induction rest generalizing key buf with
  | nil =>
    have hn : d.n ≤ spanSize d := by unfold spanSize; omega
    rw [chain]
    refine ⟨stable _ _ _ _, ?_⟩
    change ((row E d (streamAddr d key)).take d.n).length = d.n
    rw [List.length_take, row, List.length_ofFn]
    exact Nat.min_eq_left hn
  | cons next rest ih =>
    rw [chain]
    dsimp only
    rw [stable, stable]
    exact ih _ _

def observe (E : Environment) (d : Config) (a : Strategy) (y : Bytes) : View :=
  play d (fixed E d) d.budget (List.replicate d.q []) (a y)

theorem interfaces :
    (∀ p : Profile, seedBytes (profile p) = width p ∧
      QRCS.Quantitative.rate (profile p) = rate p ∧ Function.Injective (address p)) ∧
    (∀ (d : Config) (k : Bytes), address d.p (streamAddr d k) =
      .shake (profile d.p) ((finish (rate d.p) 0x1f k).map UInt8.ofFin)) ∧
    (∀ (E : Environment) (d : Config) (a : Ideal.Address) (x : Bytes),
      install (fixed E d) a x = fixed E d ∧ answer (fixed E d) a x = row E d a) ∧
    (∀ (E : Environment) (d : Config) (x : Query) (b : ℕ),
      b ≤ d.budget → legal d b x = true →
      ((row E d x.addr).take x.want).length = x.want) ∧
    (∀ (E : Environment) (d : Config) (a : Ideal.Address) (m n : ℕ), m ≤ n →
      ((row E d a).take n).take m = (row E d a).take m) ∧
    (∀ (E : Environment) (d : Config) (s : Bytes),
      (release E d s).table = fixed E d ∧ (release E d s).output.length = d.n) ∧
    (∀ (E : Environment) (d : Config) (a : Strategy) (y : Bytes),
      (observe E d a y).trace.length ≤ d.q ∧
      ((observe E d a y).trace.map cost).sum ≤ d.budget) := by
  refine ⟨?_, fun _ _ => rfl, fun E d a x => ⟨stable E d a x, rfl⟩,
    enough, ?_, ?_, ?_⟩
  · intro p
    exact ⟨by cases p <;> rfl, by cases p <;> rfl, injective p⟩
  · intro E d a m n h
    rw [List.take_take, Nat.min_eq_left h]
  · intro E d s
    exact loop E d _ _ _
  · intro E d a y
    simpa only [observe, List.length_replicate] using
      play_limits d (fixed E d) d.budget (List.replicate d.q []) (a y)

end
end QRCS.SCB.Quant
