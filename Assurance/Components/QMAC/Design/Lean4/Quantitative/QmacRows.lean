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

import AuthenticationModel
import QuantitativeBounds

/-! QSA-LEAN-06. One joint 64-byte cSHAKE256 response, with no change
of sample weight between the two representations. -/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.QMAC.Quant
open QRCS.QMAC.Auth
open QRCS.Quantitative
noncomputable section

abbrev Reply := Word 32 × Word 32

def writeWord (b : Block) : Word 32 :=
  fun i => UInt8.ofFin (b.val[i.val]'(by rw [b.property]; exact i.isLt))

def readWord (w : Word 32) : Block :=
  ⟨List.ofFn (fun i => (w i).toFin), List.length_ofFn⟩

private theorem read_write (b : Block) : readWord (writeWord b) = b := by
  apply Subtype.ext
  apply List.ext_getElem
  · exact (readWord (writeWord b)).property.trans b.property.symm
  · intro i h g
    simp only [readWord, List.getElem_ofFn, writeWord, UInt8.toFin_ofFin]

private theorem write_read (w : Word 32) : writeWord (readWord w) = w := by
  funext i
  simp only [writeWord, readWord, List.getElem_ofFn, UInt8.ofFin_toFin]

def words32 : Block ≃ Word 32 := ⟨writeWord, readWord, read_write, write_read⟩

def writeInfo (s : Bytes) : Frame := s.map UInt8.ofFin

private theorem info_roundtrip (s : Bytes) : (writeInfo s).map UInt8.toFin = s := by
  induction s with
  | nil => rfl
  | cons x xs ih => exact congrArg (List.cons x) ih

def replies : Pair ≃ Reply := Equiv.prodCongr words32 words32

variable {I : Type}

def encoded (u : Inputs I) (i : I) : Word 32 × Frame :=
  (writeWord (u i).1, writeInfo (u i).2)

private theorem distinct (u : Inputs I) : Function.Injective (encoded u) := by
  intro i j h
  have a : writeWord (u i).1 = writeWord (u j).1 := congrArg Prod.fst h
  have b : writeInfo (u i).2 = writeInfo (u j).2 := congrArg Prod.snd h
  have g := congrArg (List.map UInt8.toFin) b
  rw [info_roundtrip, info_roundtrip] at g
  exact u.injective (Prod.ext (words32.injective a) g)

/-- Public nonce is the name. The customization retains every byte. -/
def joint (E : Environment) (k : Word 32) : Interface .joint :=
  qmacPair E k

def derivePair (E : Environment) : Derive :=
  fun k n s => replies.symm (joint E (writeWord k) (writeWord n) (writeInfo s))

def rowTable (E : Environment) (u : Inputs I) (k : Word 32) (i : I) : Reply :=
  joint E k (encoded u i).1 (encoded u i).2

def tables (I : Type) : Table I ≃ (I → Reply) where
  toFun T i := replies (T i)
  invFun R i := replies.symm (R i)
  left_inv T := funext fun i => replies.symm_apply_apply (T i)
  right_inv R := funext fun i => replies.apply_symm_apply (R i)

def encodeTable (T : Table I) : I → Reply := tables I T

theorem key_rows (u : Inputs I) (E : Environment) (k : Block) :
    encodeTable (keyed (derivePair E) u k) = rowTable E u (writeWord k) := by
  funext i
  exact replies.apply_symm_apply (rowTable E u (writeWord k) i)

/-- Re-index a finite event and its whole sample space by the same bijection. -/
theorem transport {X Y : Type} (e : X ≃ Y) (p : Y → Prop) :
    prob (fun x => p (e x)) = prob p := by
  let f : {x : X // p (e x)} ≃ {y : Y // p y} :=
    { toFun := fun x => ⟨e x.val, x.property⟩
      invFun := fun y => ⟨e.symm y.val, by rw [e.apply_symm_apply]; exact y.property⟩
      left_inv := fun x => Subtype.ext (e.symm_apply_apply x.val)
      right_inv := fun y => Subtype.ext (e.apply_symm_apply y.val) }
  unfold prob count
  rw [Nat.card_congr f, Nat.card_congr e]

theorem rowCorrespondence :
    (∀ b : Block, readWord (writeWord b) = b) ∧
    (∀ w : Word 32, writeWord (readWord w) = w) ∧
    (∀ {I : Type} (u : Inputs I), Function.Injective (encoded u)) ∧
    (∀ (E : Environment) (k n : Block) (s : Bytes) (i : Fin 32),
      writeWord (derivePair E k n s).1 i =
        E (.joint (writeWord k) (writeWord n) (writeInfo s)) i.val ∧
      writeWord (derivePair E k n s).2 i =
        E (.joint (writeWord k) (writeWord n) (writeInfo s)) (32 + i.val)) ∧
    (∀ {I : Type} (u : Inputs I) (E : Environment) (k : Block),
      encodeTable (keyed (derivePair E) u k) = rowTable E u (writeWord k)) ∧
    (∀ (I : Type) (p : (I → Reply) → Prop),
      prob (fun T : Table I => p (encodeTable T)) = prob p) := by
  refine ⟨read_write, write_read, @distinct, ?_, @key_rows, fun I p => transport (tables I) p⟩
  intro E k n s i
  have h := replies.apply_symm_apply (joint E (writeWord k) (writeWord n) (writeInfo s))
  exact ⟨congrArg (fun z : Reply => z.1 i) h, congrArg (fun z : Reply => z.2 i) h⟩

end
end QRCS.QMAC.Quant
