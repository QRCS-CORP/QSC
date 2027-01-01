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

import SpongeCore

/-!
QSA-LEAN-10. Byte-oriented squeezing from the state after the last
padded absorption. Each additional output block advances the state once.
-/

set_option autoImplicit false
namespace QRCS.Keccak
open QRCS.SCB

/-- Emit up to r bytes per state. A zero rate returns an empty list.
The sponge profiles use positive rates of at most 200 bytes. -/
def squeeze (f : Lanes → Lanes) (r : Nat) (s : Lanes) (n : Nat) : Bytes :=
  if 0 < r ∧ r < n then
    (List.ofFn s).take r ++ squeeze f r (f s) (n - r)
  else
    ((List.ofFn s).take r).take n
termination_by n
decreasing_by omega

/-- The first block is read directly, including an exact rate-length request. -/
theorem squeeze_first (f : Lanes → Lanes) (r : Nat) (s : Lanes) (n : Nat) (h : n ≤ r) :
    squeeze f r s n = (List.ofFn s).take n := by
  rw [squeeze, ite_eq_right (show ¬ (0 < r ∧ r < n) by omega),
      List.take_take, Nat.min_eq_left h]

/-- An output crossing the first rate boundary continues at the next state. -/
private theorem squeeze_more (f : Lanes → Lanes) (r : Nat) (s : Lanes) (n : Nat)
    (hr : 0 < r) (h : r < n) :
    squeeze f r s n = (List.ofFn s).take r ++ squeeze f r (f s) (n - r) := by
  rw [squeeze, ite_eq_left (And.intro hr h)]

/-- A full rate block followed by any number of additional bytes. -/
theorem squeeze_step (f : Lanes → Lanes) (r : Nat) (s : Lanes) (n : Nat)
    (hr : 0 < r) :
    squeeze f r s (r + n) = (List.ofFn s).take r ++ squeeze f r (f s) n := by
  cases n with
  | zero =>
    rw [Nat.add_zero, squeeze_first f r s r (Nat.le_refl r),
        squeeze_first f r (f s) 0 (Nat.zero_le r), List.take_zero, List.append_nil]
  | succ n =>
    rw [squeeze_more f r s (r + n.succ) hr (by omega), Nat.add_sub_cancel_left]

/-- Every legal rate yields the requested byte count for any output length. -/
theorem squeeze_length (f : Lanes → Lanes) (r : Nat) (s : Lanes) (n : Nat)
    (hr : 0 < r) (hu : r ≤ 200) : (squeeze f r s n).length = n := by
  induction n using Nat.strongRecOn generalizing s with
  | ind n ih =>
    by_cases h : n ≤ r
    · rw [squeeze_first f r s n h, List.length_take, List.length_ofFn,
          Nat.min_eq_left (Nat.le_trans h hu)]
    · rw [squeeze_more f r s n hr (by omega), List.length_append, List.length_take,
          List.length_ofFn, Nat.min_eq_left hu, ih (n - r) (by omega) (f s)]
      omega

/-- Extending a request preserves every byte already requested. -/
theorem squeeze_prefix (f : Lanes → Lanes) (r : Nat) (s : Lanes) (m n : Nat)
    (hr : 0 < r) (hu : r ≤ 200) (h : m ≤ n) :
    (squeeze f r s n).take m = squeeze f r s m := by
  induction n using Nat.strongRecOn generalizing s m with
  | ind n ih =>
    by_cases hn : n ≤ r
    · rw [squeeze_first f r s n hn, squeeze_first f r s m (Nat.le_trans h hn),
          List.take_take, Nat.min_eq_left h]
    · rw [squeeze_more f r s n hr (by omega), List.take_append, List.length_take,
          List.length_ofFn, Nat.min_eq_left hu, List.take_take]
      by_cases hm : m ≤ r
      · rw [Nat.min_eq_left hm, show m - r = 0 by omega, List.take_zero,
            List.append_nil, squeeze_first f r s m hm]
      · rw [Nat.min_eq_right (show r ≤ m by omega), squeeze_more f r s m hr (by omega),
            ih (n - r) (by omega) (f s) (m - r) (by omega)]

/-- Length, XOF prefix consistency, initial block order and block transitions. -/
theorem squeezing :
    ∀ (f : Lanes → Lanes) (r : Nat) (s : Lanes), 0 < r → r ≤ 200 →
      (∀ n : Nat, (squeeze f r s n).length = n) ∧
      (∀ m n : Nat, m ≤ n → (squeeze f r s n).take m = squeeze f r s m) ∧
      (∀ n : Nat, n ≤ r → squeeze f r s n = (List.ofFn s).take n) ∧
      (∀ n : Nat, squeeze f r s (r + n) =
        (List.ofFn s).take r ++ squeeze f r (f s) n) := by
  intro f r s hr hu
  exact ⟨fun n => squeeze_length f r s n hr hu,
    fun m n => squeeze_prefix f r s m n hr hu, squeeze_first f r s,
    fun n => squeeze_step f r s n hr⟩

end QRCS.Keccak
