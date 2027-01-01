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

import QmacRows
import SpKmac

/-!
QSA-LEAN-12. QMAC reads H and F from one cSHAKE256 transcript. The
32-byte master is the data, the nonce is the function name and all
customization bytes are preserved. Other environment rows stay external.
The abstract list equations are total. Interpretation as SP 800-185
integer fields requires representable bit counts, as in QSA-LEAN-11.
-/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.Integration.Qmac
open QRCS.QMAC QRCS.QMAC.Auth QRCS.QMAC.Quant QRCS.Quantitative QRCS.SP800185
noncomputable section

/-- Address a byte by requesting just enough of this same stream. -/
def jointByte (k n : Word 32) (s : Frame) (i : Nat) : UInt8 :=
  UInt8.ofFin ((cshake .shake256 (readWord k).val (readWord n).val
    (s.map UInt8.toFin) (i + 1)).getD i 0)

/-- Supply the joint derivation at each complete QMAC address. -/
def rows (E : Environment) : Environment
  | .joint k n s => jointByte k n s
  | a => E a

private theorem decodeInfo (s : Bytes) : (writeInfo s).map UInt8.toFin = s := by
  induction s with
  | nil => rfl
  | cons x xs ih => exact congrArg (List.cons x) ih

private theorem readAt (x : Bytes) (i : Nat) (hi : i < x.length) :
    x.getD i 0 = x[i] := by
  rw [List.getD_eq_getElem?_getD, List.getD_getElem?, dite_eq_left hi]

private theorem prefixByte (x : Bytes) (i : Nat) (hi : i < x.length) :
    (x.take (i + 1)).getD i 0 = x.getD i 0 := by
  have ht : i < (x.take (i + 1)).length := by rw [List.length_take]; omega
  rw [readAt _ _ ht, readAt _ _ hi, List.getElem_take]

private theorem selectedByte (E : Environment) (k n : Block) (s : Bytes)
    (len i : Nat) (hi : i < len) :
    (rows E (.joint (writeWord k) (writeWord n) (writeInfo s)) i).toFin =
      (cshake .shake256 k.val n.val s len).getD i 0 := by
  have h := csOutput .shake256 k.val n.val s (i + 1) len
  rw [rows, jointByte, UInt8.toFin_ofFin, rowCorrespondence.1 k, rowCorrespondence.1 n,
    decodeInfo, ← h.2.1 (by omega)]
  exact prefixByte _ _ (by rw [h.1]; exact hi)

/-- The name is always nonempty and carries the bit count 256. The selected
row agrees with every finite prefix, using the named 136-byte-rate sponge. -/
theorem jointRow :
    ∀ (E : Environment) (k n : Block) (s : Bytes) (len : Nat),
      plain n.val s = false ∧
      header 136 n.val s = bytepad 136 (([2, 1, 0] ++ n.val) ++ encodeString s) ∧
      (s.length * 8 < 2^64 → splitString (encodeString s) = (s, [])) ∧
      (cshake .shake256 k.val n.val s len).length = len ∧
      cshake .shake256 k.val n.val s len =
        QRCS.Keccak.sponge QRCS.Keccak.fixed 136 0x04 (header 136 n.val s ++ k.val) len ∧
      (∀ i : Nat, i < len →
        (rows E (.joint (writeWord k) (writeWord n) (writeInfo s)) i).toFin =
          (cshake .shake256 k.val n.val s len).getD i 0) := by
  intro E k n s len
  have hp : plain n.val s = false := by
    have hn := n.property
    cases h : n.val with
    | nil => rw [h, List.length_nil] at hn; contradiction
    | cons x xs => rfl
  have he : encodeString n.val = [2, 1, 0] ++ n.val := by
    rw [encodeString, n.property, show QRCS.SCB.leftEncode (32 * 8) = [2, 1, 0] by rfl]
  refine ⟨hp, ?_, ?_, (csOutput .shake256 k.val n.val s 0 len).1,
    (specialization .shake256 k.val n.val s len).2.1 hp, selectedByte E k n s len⟩
  · rw [header, he]
  · intro hs
    simpa only [List.append_nil] using splitString_ok s [] hs

/-- Direct extraction of the hash-key block from the joint response. -/
def hashKey (k n : Block) (s : Bytes) : Block :=
  ⟨(cshake .shake256 k.val n.val s 64).take 32, by
    rw [List.length_take, (csOutput .shake256 k.val n.val s 0 64).1,
      Nat.min_eq_left (by decide : 32 ≤ 64)]⟩

/-- Direct extraction of the final mask from bytes 32 through 63. -/
def maskKey (k n : Block) (s : Bytes) : Block :=
  ⟨(cshake .shake256 k.val n.val s 64).drop 32, by
    rw [List.length_drop, (csOutput .shake256 k.val n.val s 0 64).1,
      show (64 : Nat) - 32 = 32 by decide]⟩

private theorem splitBlocks (h f : Block) (x : Bytes) (hx : x.length = 64)
    (hb : ∀ i : Fin 32, (writeWord h i).toFin = x.getD i.val 0 ∧
      (writeWord f i).toFin = x.getD (32 + i.val) 0) :
    h.val = x.take 32 ∧ f.val = x.drop 32 := by
  constructor
  · apply List.ext_getElem
    · rw [h.property, List.length_take, hx, Nat.min_eq_left (by decide : 32 ≤ 64)]
    · intro i hi _
      have hi32 : i < 32 := by rw [h.property] at hi; exact hi
      have b : (writeWord h ⟨i, hi32⟩).toFin = x.getD i 0 := (hb ⟨i, hi32⟩).1
      rw [writeWord, UInt8.toFin_ofFin, readAt x i (by omega)] at b
      rw [List.getElem_take]
      exact b
  · apply List.ext_getElem
    · rw [f.property, List.length_drop, hx, show (64 : Nat) - 32 = 32 by decide]
    · intro i hi _
      have hi32 : i < 32 := by rw [f.property] at hi; exact hi
      have b : (writeWord f ⟨i, hi32⟩).toFin = x.getD (32 + i) 0 := (hb ⟨i, hi32⟩).2
      rw [writeWord, UInt8.toFin_ofFin, readAt x (32 + i) (by omega)] at b
      rw [List.getElem_drop]
      exact b

/-- The quantitative interface recovers the two ordered blocks without
truncation, padding, reordering or an independently derived second key. -/
theorem extraction :
    ∀ (E : Environment) (k n : Block) (s : Bytes),
      derivePair (rows E) k n s = (hashKey k n s, maskKey k n s) ∧
      (derivePair (rows E) k n s).1.val = (cshake .shake256 k.val n.val s 64).take 32 ∧
      (derivePair (rows E) k n s).2.val = (cshake .shake256 k.val n.val s 64).drop 32 ∧
      (derivePair (rows E) k n s).1.val ++ (derivePair (rows E) k n s).2.val =
        cshake .shake256 k.val n.val s 64 := by
  intro E k n s
  have pieces := splitBlocks (derivePair (rows E) k n s).1 (derivePair (rows E) k n s).2
    (cshake .shake256 k.val n.val s 64) (csOutput .shake256 k.val n.val s 0 64).1
  have splitAt := pieces (by
    intro i
    have hw := rowCorrespondence.2.2.2.1 (rows E) k n s i
    constructor
    · rw [hw.1]
      exact selectedByte E k n s 64 i.val (by omega)
    · rw [hw.2]
      exact selectedByte E k n s 64 (32 + i.val) (by omega))
  refine ⟨Prod.ext (Subtype.ext splitAt.1) (Subtype.ext splitAt.2), splitAt.1, splitAt.2, ?_⟩
  rw [splitAt.1, splitAt.2, List.take_append_drop]

/-- The actual keyed table and tag computation use the same H and F for
every partition of a message. No distributional hypothesis is needed. -/
theorem keyedTags :
    ∀ {I : Type} (E : Environment) (u : Inputs I) (k : Block) (i : I) (cs : List Bytes),
      encodeTable (keyed (derivePair (rows E)) u k) = rowTable (rows E) u (writeWord k) ∧
      keyed (derivePair (rows E)) u k i =
        (hashKey k (u i).1 (u i).2, maskKey k (u i).1 (u i).2) ∧
      tag (keyed (derivePair (rows E)) u k i) cs.flatten =
        streamTag (hashKey k (u i).1 (u i).2) (maskKey k (u i).1 (u i).2) cs ∧
      encode (tag (keyed (derivePair (rows E)) u k i) cs.flatten) =
        (messagePoly cs.flatten).eval (encode (hashKey k (u i).1 (u i).2)) +
          encode (maskKey k (u i).1 (u i).2) := by
  intro I E u k i cs
  have hk : keyed (derivePair (rows E)) u k i =
      (hashKey k (u i).1 (u i).2, maskKey k (u i).1 (u i).2) :=
    (extraction E k (u i).1 (u i).2).1
  have ht : tag (keyed (derivePair (rows E)) u k i) cs.flatten =
      streamTag (hashKey k (u i).1 (u i).2) (maskKey k (u i).1 (u i).2) cs := by
    rw [hk, tag]
    exact partition_tag _ _ [cs.flatten] cs (by rw [List.flatten_singleton])
  exact ⟨key_rows u (rows E) k, hk, ht, (congrArg encode ht).trans (stream_eval _ _ cs)⟩

end
end QRCS.Integration.Qmac
