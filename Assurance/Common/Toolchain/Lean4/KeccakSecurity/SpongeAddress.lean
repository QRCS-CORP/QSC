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

import PermutationLaw
import QmacIntegration
import SpFields

/-!
QSA-LEAN-13. Index the complete sponge input by master and public label.
A 32-byte suffix fixes the split even when customization lengths vary.
Every output here fits the first 136-byte rate block.
-/

set_option autoImplicit false
namespace QRCS.KeccakSecurity
open QRCS.QMAC QRCS.QMAC.Auth QRCS.QMAC.Quant
open QRCS.Quantitative QRCS.SP800185 QRCS.Integration.Qmac
noncomputable section

/-- Actual unpadded bytes preceding the named-mode delimiter. -/
def addressBytes {I : Type} (u : Inputs I) (j : Block × I) : Bytes :=
  header 136 (u j.2).1.val (u j.2).2 ++ j.1.val

def fits {I : Type} (u : Inputs I) : Prop :=
  ∀ i, (u i).2.length * 8 < 2^64

def blocks136 (x : Bytes) : ℕ := x.length / 136 + 1

/-- One ordered 64-byte reply under any shared transition. -/
def spongePair (K : QRCS.SCB.Keccak) (x : Bytes) : Reply :=
  let y := QRCS.Keccak.sponge K 136 0x04 x 64
  (fun i => UInt8.ofFin (y.getD i.val 0),
   fun i => UInt8.ofFin (y.getD (32 + i.val) 0))

/-- All address bytes bind both fields and the master. For any shared
transition the 64-byte response consumes no extra squeeze block. -/
theorem addressLaw :
    ∀ {I : Type} (u : Inputs I), fits u →
      Function.Injective (addressBytes u) ∧
      (∀ (k : Block) (i : I),
        blocks136 (addressBytes u (k, i)) =
          (header 136 (u i).1.val (u i).2).length / 136 + 1) ∧
      (∀ (K : QRCS.SCB.Keccak) (x : Bytes),
        (QRCS.SCB.finish 136 0x04 x).length = blocks136 x * 136 ∧
        QRCS.Keccak.sponge K 136 0x04 x 64 =
          QRCS.SCB.firstBytes K 136 64 (QRCS.SCB.finish 136 0x04 x)) := by
  intro I u h
  refine ⟨?_, ?_, ?_⟩
  · rintro ⟨k, i⟩ ⟨l, j⟩ e
    change header 136 (u i).1.val (u i).2 ++ k.val =
      header 136 (u j).1.val (u j).2 ++ l.val at e
    have w := k.property.trans l.property.symm
    have hk : k = l := Subtype.ext (List.append_inj_right' e w)
    have fields := (fieldBinding 136 (u i).1.val (u i).2 (u j).1.val (u j).2
      (by decide) (by rw [(u i).1.property]; decide) (h i)
      (by rw [(u j).1.property]; decide) (h j)).1 (List.append_inj_left' e w)
    exact Prod.ext hk (u.injective (Prod.ext (Subtype.ext fields.1) fields.2))
  · intro k i
    change (header 136 (u i).1.val (u i).2 ++ k.val).length / 136 + 1 = _
    rw [List.length_append, k.property]
    have aligned := header_mod 136 (by decide) (u i).1.val (u i).2
    omega
  · intro K x
    have f := QRCS.Keccak.absorption K 136 0x04 x [x] 64
      (by decide) (by decide) (by rw [List.flatten_singleton])
    exact ⟨f.2.2.2.2.1, f.2.2.2.2.2.2 (by decide)⟩

/-- The concrete endpoint of the comparison is the same joint row
used by the retained QMAC authentication theorem. -/
theorem fixedTable :
    ∀ {I : Type} (E : Environment) (u : Inputs I) (k : Block) (i : I),
      spongePair QRCS.Keccak.fixed (addressBytes u (k, i)) =
        rowTable (rows E) u (writeWord k) i := by
  intro I E u k i
  have h := jointRow E k (u i).1 (u i).2 64
  have atByte (j : ℕ) (hj : j < 64) :
      UInt8.ofFin ((QRCS.Keccak.sponge QRCS.Keccak.fixed 136 0x04
        (addressBytes u (k, i)) 64).getD j 0) =
      rows E (.joint (writeWord k) (writeWord (u i).1) (writeInfo (u i).2)) j := by
    have b := h.2.2.2.2.2 j hj
    rw [h.2.2.2.2.1] at b
    exact (congrArg UInt8.ofFin b.symm).trans (UInt8.ofFin_toFin _)
  apply Prod.ext
  · funext j
    exact atByte j.val (by omega)
  · funext j
    exact atByte (32 + j.val) (by omega)

end
end QRCS.KeccakSecurity
