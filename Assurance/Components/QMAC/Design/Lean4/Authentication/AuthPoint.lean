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

import Difference
import AuthCount

/-!
QMAC-05. At a fixed derivation input the public history contains at most
one disclosed message and full tag. Describe exactly the remaining free
coordinate and count the values for which a fresh proposal is accepted.
-/

set_option autoImplicit false
open Polynomial
namespace QRCS.QMAC.Auth
noncomputable section

/-- Both final blocks count toward the common frame limit. -/
def valid (d : ℕ) (m : Bytes) : Prop :=
  m.length < 2^64 ∧ m.length / 32 + 2 ≤ d

/-- The partition-independent full tag with the first block H and second block F. -/
def tag (k : Block × Block) (m : Bytes) : Block :=
  streamTag k.1 k.2 [m]

/-- A table entry must reproduce its disclosed tag, if one exists. -/
def agrees (o : Option (Bytes × Block)) (k : Block × Block) : Prop :=
  ∀ m t, o = some (m, t) → tag k m = t

/-- Before a disclosure vary the mask. After one disclosure vary H. -/
def coord (o : Option (Bytes × Block)) (k : Block × Block) : Block :=
  match o with
  | none => k.2
  | some _ => k.1

/-- For each H a single mask realizes the disclosed full tag. -/
private def maskFor (h : Block) (m : Bytes) (t : Block) : Block :=
  xorBlock (finishAcc h (runChunks h [m])) t

private theorem tag_iff (h f : Block) (m : Bytes) (t : Block) :
    tag (h, f) m = t ↔ f = maskFor h m t := by
  let r := finishAcc h (runChunks h [m])
  have twice (b : Block) : xorBlock r (xorBlock r b) = b := by
    apply block_bijection.1
    rw [encode_xor, encode_xor, ← add_assoc, field_cancel, zero_add]
  change xorBlock r f = t ↔ f = xorBlock r t
  constructor
  · intro e
    rw [← e, twice]
  · intro e
    rw [e, twice]

/-- Replace the free coordinate while preserving the public disclosure. -/
def replaceKey (o : Option (Bytes × Block)) (k : Block × Block) (x : Block) :
    Block × Block :=
  match o with
  | none => (k.1, x)
  | some (a, b) => (x, maskFor x a b)

theorem replace_agrees (o : Option (Bytes × Block)) (k : Block × Block) (x : Block) :
    agrees o (replaceKey o k x) := by
  intro m t e
  subst o
  exact (tag_iff x (maskFor x m t) m t).mpr rfl

theorem coord_replace (o : Option (Bytes × Block)) (k : Block × Block) (x : Block) :
    coord o (replaceKey o k x) = x := by
  cases o with
  | none => rfl
  | some p => rfl

theorem replace_inverse (o : Option (Bytes × Block)) (k : Block × Block) (x : Block)
    (hk : agrees o k) :
    replaceKey o (replaceKey o k x) (coord o k) = k := by
  cases o with
  | none => rfl
  | some p =>
    obtain ⟨a, b⟩ := p
    have hf := (tag_iff k.1 k.2 a b).mp (hk a b rfl)
    exact congrArg (fun y : Block => (k.1, y)) hf.symm

/-- With no disclosure exactly one full mask realizes any candidate tag. -/
theorem fresh_count (k : Block × Block) (m : Bytes) (t : Block) :
    count (fun x => tag (replaceKey none k x) m = t) = 1 := by
  apply Nat.card_eq_one_iff_exists.mpr
  refine ⟨⟨maskFor k.1 m t, (tag_iff _ _ _ _).mpr rfl⟩, ?_⟩
  intro y
  exact Subtype.ext ((tag_iff k.1 y.val m t).mp y.property)

/-- An alternative full tag for the very same bytes cannot be accepted. -/
theorem changed_tag_count (k : Block × Block) (m : Bytes) (b t : Block) (hne : b ≠ t) :
    count (fun x => tag (replaceKey (some (m, b)) k x) m = t) = 0 := by
  have e : (fun x => tag (replaceKey (some (m, b)) k x) m = t) =
      (fun _ : Block => False) := by
    funext x
    exact propext (iff_false_intro fun h =>
      hne ((replace_agrees (some (m, b)) k x m b rfl).symm.trans h))
  rw [e, count_false]

/-- Under one disclosure, acceptance for distinct bytes is a QMAC-04 event. -/
private theorem tag_difference (k : Block × Block) (a m : Bytes) (b t x : Block) :
    tag (replaceKey (some (a, b)) k x) m = t ↔
    (messagePoly m).eval (encode x) + (messagePoly a).eval (encode x) =
      encode t + encode b := by
  have e := stream_xor x (maskFor x a b) [m] [a]
  rw [encode_xor, List.flatten_singleton, List.flatten_singleton] at e
  let u := replaceKey (some (a, b)) k x
  change encode (tag u m) + encode (tag u a) = _ at e
  rw [replace_agrees (some (a, b)) k x a b rfl] at e
  rw [← e, add_left_inj]
  exact block_bijection.1.eq_iff.symm

/-- Count acceptable free coordinates for one fixed fresh candidate. -/
theorem point_bound (d : ℕ) (o : Option (Bytes × Block)) (k : Block × Block)
    (m : Bytes) (t : Block) (hv : valid d m)
    (ho : ∀ a b, o = some (a, b) → valid d a) (hf : o ≠ some (m, t)) :
    count (fun x => tag (replaceKey o k x) m = t) ≤ (if o = none then 1 else d) := by
  cases o with
  | none =>
    rw [fresh_count, ite_eq_left rfl]
  | some p =>
    obtain ⟨a, b⟩ := p
    rw [ite_eq_right (by simp)]
    by_cases h : m = a
    · subst a
      have hn : b ≠ t := by
        intro e
        exact hf (by rw [e])
      rw [changed_tag_count k m b t hn]
      exact Nat.zero_le _
    · have ha := ho a b rfl
      have bound := (hash_difference m a (encode t + encode b) d
        hv.1 ha.1 h hv.2 ha.2).2.2.1
      refine le_trans ?_ (bound.trans (min_le_right _ _))
      apply le_of_eq
      apply Nat.card_congr
      apply Equiv.subtypeEquiv (Equiv.ofBijective encode block_bijection)
      exact tag_difference k a m b t

end
end QRCS.QMAC.Auth
