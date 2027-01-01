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

import ScbDomains
import ScbTransfer
import PermutationLaw

/-!
QSA-LEAN-14. Parameterize the SCB table by a single state transition.
In particular neither the caller nor the function label selects a second
permutation. Recover the integrated SCB computation at the fixed instance.
-/

set_option autoImplicit false
set_option exponentiation.threshold 1024
set_option maxHeartbeats 1200000
namespace QRCS.ScbSecurity
open QRCS.SCB QRCS.SCB.Ideal QRCS.SCB.Model
open QRCS.Quantitative (Environment)
open QRCS.Keccak QRCS.SP800185
noncomputable section

/-- Read a framed input exactly once. Internal addresses are whole blocks.
On arbitrary public inputs the feed operation retains any incomplete tail. -/
def reader (K : QRCS.SCB.Keccak) (r : Nat) (x : Bytes) (n : Nat) : Bytes :=
  squeeze (K 24) r (feed K r fresh x).lanes n

/-- One byte of the row. The index selects a prefix length, never a new address. -/
private def readByte (K : QRCS.SCB.Keccak) (r : Nat) (x : Bytes) (i : Nat) : Octet :=
  (reader K r x (i + 1)).getD i 0

/-- Instantiate all SCB addresses. Only SCB addresses are used. -/
def world (K : QRCS.SCB.Keccak) : QRCS.Quantitative.Environment
  | .cshake p x | .sha3 p x | .shake p x =>
    fun i => UInt8.ofFin (readByte K (QRCS.Quantitative.rate p) (x.map UInt8.toFin) i)
  | _ => fun _ => 0

private theorem back (x : Bytes) : (x.map UInt8.ofFin).map UInt8.toFin = x := by
  induction x with
  | nil => rfl
  | cons b bs ih => exact congrArg (List.cons b) ih

private theorem address_byte (K : QRCS.SCB.Keccak) (p : Profile)
    (a : Address) (i : Nat) :
    (world K (Quant.address p a) i).toFin = readByte K (rate p) a.input i := by
  have hr : QRCS.Quantitative.rate (Quant.profile p) = rate p := by cases p <;> rfl
  obtain ⟨domain, x⟩ := a
  cases domain <;> simp only [Quant.address, world, hr, back, UInt8.toFin_ofFin]

private theorem enc_len (K : QRCS.SCB.Keccak) (p : Profile) (x : Bytes) (n : Nat) :
    (reader K (rate p) x n).length = n :=
  squeeze_length (K 24) (rate p) (feed K (rate p) fresh x).lanes n (sizes p).1 (sizes p).2.1

private theorem enc_take (K : QRCS.SCB.Keccak) (p : Profile) (x : Bytes) (m n : Nat) (h : m ≤ n) :
    (reader K (rate p) x n).take m = reader K (rate p) x m :=
  squeeze_prefix (K 24) (rate p) (feed K (rate p) fresh x).lanes m n (sizes p).1 (sizes p).2.1 h

private theorem read_at (K : QRCS.SCB.Keccak) (p : Profile) (x : Bytes) (n i : Nat)
    (h : i < (reader K (rate p) x n).length) :
    readByte K (rate p) x i = (reader K (rate p) x n)[i] := by
  have hi : i + 1 ≤ n := by
    have bound := h
    rw [enc_len] at bound
    exact bound
  have htake : i < ((reader K (rate p) x n).take (i + 1)).length := by
    rw [List.length_take, enc_len, Nat.min_eq_left hi]
    exact Nat.lt_succ_self i
  rw [readByte, ← enc_take K p x (i + 1) n hi, List.getD_eq_getElem?_getD,
    List.getD_getElem?, dite_eq_left htake, List.getElem_take]

private theorem row_eq (K : QRCS.SCB.Keccak) (d : Config) (a : Address) :
    Quant.row (world K) d a = reader K (rate d.p) a.input (Quant.span d a) := by
  unfold Quant.row
  apply List.ext_getElem
  · rw [List.length_ofFn, enc_len]
  · intro i _ h
    rw [List.getElem_ofFn, address_byte]
    exact read_at K d.p a.input _ i h

private theorem row_take (K : QRCS.SCB.Keccak) (d : Config)
    (a : Address) (n : Nat) (h : n ≤ Quant.span d a) :
    (Quant.row (world K) d a).take n = reader K (rate d.p) a.input n := by
  rw [row_eq, enc_take K d.p a.input n (Quant.span d a) h]

/-- The complete finite row, all its prefixes and every legal public reply
agree with the byte reader on the original encoded input. -/
theorem sharedRows :
    ∀ (K : QRCS.SCB.Keccak) (d : Config),
      (∀ (a : Address) (n : Nat), n ≤ Quant.span d a →
        (Quant.row (world K) d a).take n =
          squeeze (K 24) (rate d.p) (feed K (rate d.p) fresh a.input).lanes n) ∧
      (∀ (q : Query) (b : Nat) (proposal : Bytes), b ≤ d.budget → legal d b q = true →
        (answer (Quant.fixed (world K) d) q.addr proposal).take q.want =
          reader K (rate d.p) q.addr.input q.want) := by
  intro K d
  refine ⟨row_take K d, ?_⟩
  intro q b proposal hb hq
  have hn := Quant.interfaces.2.2.2.1 (world K) d q b hb hq
  rw [List.length_take, Quant.row, List.length_ofFn] at hn
  exact row_take K d q.addr q.want (by omega)

/-- Fixed Keccak recovers the prior pass semantics exactly. Every choice
of transition leaves the very same table for the observer. -/
theorem sharedRelease :
    ∀ (d : Config) (s : Bytes),
      world QRCS.Keccak.fixed = QRCS.Integration.Scb.environment (fun _ _ => 0) ∧
      (Quant.release (world QRCS.Keccak.fixed) d s).output =
        QRCS.Integration.Scb.passes d
          (cshake (QRCS.Integration.Scb.xof d.p) s scbName d.info (width d.p))
          (zeroWorkspace d.mem) d.cpu ∧
      (∀ K : QRCS.SCB.Keccak,
        (Quant.release (world K) d s).table = Quant.fixed (world K) d ∧
        (Quant.release (world K) d s).output.length = d.n) := by
  intro d s
  have h : world QRCS.Keccak.fixed = QRCS.Integration.Scb.environment (fun _ _ => 0) := by
    funext a
    cases a <;> rfl
  refine ⟨h, ?_, fun K => Quant.interfaces.2.2.2.2.2.1 (world K) d s⟩
  rw [h]
  exact (QRCS.Integration.Scb.generation (fun _ _ => 0) d s).1

end
end QRCS.ScbSecurity
