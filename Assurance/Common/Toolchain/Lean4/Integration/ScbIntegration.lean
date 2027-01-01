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

import ScbRows
import SpKmac

/-!
QSA-LEAN-12. Bind the SCB quantitative table to the byte permutation,
keeping the complete SCB-05 address as the already padded input. Relate
the private chain to SCB-04 line writes and expansion at both profiles.
-/

set_option autoImplicit false
set_option exponentiation.threshold 1024
namespace QRCS.Integration.Scb
open QRCS.SCB QRCS.SCB.Model QRCS.SCB.Ideal QRCS.Keccak QRCS.SP800185
noncomputable section

/-- Matching output mode for the named derivation, fill and final expansion. -/
def xof : Profile → XofMode
  | .p256 => .shake256
  | .p512 => .qsc512

/-- Each pass commits exactly one full SHA3 digest. -/
def hashMode : Profile → HashMode
  | .p256 => .sha256
  | .p512 => .sha512

private theorem xrate (p : Profile) : xofRate (xof p) = rate p := by cases p <;> rfl
private theorem hrate (p : Profile) : hashRate (hashMode p) = rate p := by cases p <;> rfl
private theorem hwidth (p : Profile) : digestBytes (hashMode p) = width p := by cases p <;> rfl

/-- Read a framed input exactly once. Internal addresses are whole blocks.
On arbitrary public inputs the feed operation retains any incomplete tail. -/
def encoded (r : Nat) (x : Bytes) (n : Nat) : Bytes :=
  squeeze keccakF r (feed fixed r fresh x).lanes n

/-- One byte of the row. The index selects a prefix length, never a new address. -/
private def readByte (r : Nat) (x : Bytes) (i : Nat) : Octet :=
  (encoded r x (i + 1)).getD i 0

/-- Instantiate all SCB addresses. Other constructions keep their own bindings. -/
def environment (other : QRCS.Quantitative.Environment) : QRCS.Quantitative.Environment
  | .cshake p x | .sha3 p x | .shake p x =>
    fun i => UInt8.ofFin (readByte (QRCS.Quantitative.rate p) (x.map UInt8.toFin) i)
  | a => other a

private theorem back (x : Bytes) : (x.map UInt8.ofFin).map UInt8.toFin = x := by
  induction x with
  | nil => rfl
  | cons b bs ih => exact congrArg (List.cons b) ih

private theorem address_byte (other : QRCS.Quantitative.Environment) (p : Profile)
    (a : Address) (i : Nat) :
    (environment other (Quant.address p a) i).toFin = readByte (rate p) a.input i := by
  have hr : QRCS.Quantitative.rate (Quant.profile p) = rate p := by cases p <;> rfl
  obtain ⟨domain, x⟩ := a
  cases domain <;> simp only [Quant.address, environment, hr, back, UInt8.toFin_ofFin]

private theorem enc_len (p : Profile) (x : Bytes) (n : Nat) :
    (encoded (rate p) x n).length = n :=
  squeeze_length keccakF (rate p) (feed fixed (rate p) fresh x).lanes n (sizes p).1 (sizes p).2.1

private theorem enc_take (p : Profile) (x : Bytes) (m n : Nat) (h : m ≤ n) :
    (encoded (rate p) x n).take m = encoded (rate p) x m :=
  squeeze_prefix keccakF (rate p) (feed fixed (rate p) fresh x).lanes m n (sizes p).1 (sizes p).2.1 h

private theorem read_at (p : Profile) (x : Bytes) (n i : Nat)
    (h : i < (encoded (rate p) x n).length) :
    readByte (rate p) x i = (encoded (rate p) x n)[i] := by
  have hi : i + 1 ≤ n := by
    have bound := h
    rw [enc_len] at bound
    exact bound
  have htake : i < ((encoded (rate p) x n).take (i + 1)).length := by
    rw [List.length_take, enc_len, Nat.min_eq_left hi]
    exact Nat.lt_succ_self i
  rw [readByte, ← enc_take p x (i + 1) n hi, List.getD_eq_getElem?_getD,
    List.getD_getElem?, dite_eq_left htake, List.getElem_take]

private theorem row_eq (other : QRCS.Quantitative.Environment) (d : Config) (a : Address) :
    Quant.row (environment other) d a = encoded (rate d.p) a.input (Quant.span d a) := by
  unfold Quant.row
  apply List.ext_getElem
  · rw [List.length_ofFn, enc_len]
  · intro i _ h
    rw [List.getElem_ofFn, address_byte]
    exact read_at d.p a.input _ i h

private theorem row_take (other : QRCS.Quantitative.Environment) (d : Config)
    (a : Address) (n : Nat) (h : n ≤ Quant.span d a) :
    (Quant.row (environment other) d a).take n = encoded (rate d.p) a.input n := by
  rw [row_eq, enc_take d.p a.input n (Quant.span d a) h]

/-- The complete finite row, all its prefixes and every legal public reply
agree with the byte reader on the original encoded input. -/
theorem encodedRows :
    ∀ (other : QRCS.Quantitative.Environment) (d : Config),
      (∀ (a : Address) (n : Nat), n ≤ Quant.span d a →
        (Quant.row (environment other) d a).take n =
          squeeze keccakF (rate d.p) (feed fixed (rate d.p) fresh a.input).lanes n) ∧
      (∀ (q : Query) (b : Nat) (proposal : Bytes), b ≤ d.budget → legal d b q = true →
        (answer (Quant.fixed (environment other) d) q.addr proposal).take q.want =
          encoded (rate d.p) q.addr.input q.want) := by
  intro other d
  refine ⟨row_take other d, ?_⟩
  intro q b proposal hb hq
  have hn := Quant.interfaces.2.2.2.1 (environment other) d q b hb hq
  rw [List.length_take, Quant.row, List.length_ofFn] at hn
  exact row_take other d q.addr q.want (by omega)

private theorem initial (other : QRCS.Quantitative.Environment) (d : Config)
    (seed : Bytes) (n : Nat) (h : n ≤ spanSize d) :
    (Quant.row (environment other) d (startAddr d seed)).take n =
      cshake (xof d.p) seed scbName d.info n := by
  rw [row_take other d (startAddr d seed) n h,
    (specialization (xof d.p) seed scbName d.info n).2.2, xrate]
  rfl

private theorem stream (other : QRCS.Quantitative.Environment) (d : Config)
    (key : Bytes) (n : Nat) (h : n ≤ spanSize d) :
    (Quant.row (environment other) d (streamAddr d key)).take n =
      shake (xof d.p) key n := by
  rw [row_take other d (streamAddr d key) n h, shake, observe_eq, sponge, xrate]
  rfl

private theorem commit (other : QRCS.Quantitative.Environment) (d : Config)
    (key buf tape : Bytes) :
    (Quant.row (environment other) d (digestAddr d key buf tape)).take (width d.p) =
      sha3 (hashMode d.p) (hashPrefix d.mem key buf (blocks d tape) (lineCount d.mem)) := by
  rw [row_take other d (digestAddr d key buf tape) _ (Nat.le_refl (width d.p)),
    sha3, observe_eq, sponge, hrate, hwidth]
  rfl

/-- The three canonical internal addresses recover the named seed expansion,
the shared SHAKE row at both request lengths and the complete SHA3 transcript. -/
theorem operations :
    ∀ (other : QRCS.Quantitative.Environment) (d : Config) (seed key buf tape : Bytes),
      (Quant.row (environment other) d (startAddr d seed)).take (width d.p) =
        cshake (xof d.p) seed scbName d.info (width d.p) ∧
      (Quant.row (environment other) d (streamAddr d key)).take (fillSize d) =
        shake (xof d.p) key (fillSize d) ∧
      (Quant.row (environment other) d (streamAddr d key)).take d.n =
        shake (xof d.p) key d.n ∧
      (Quant.row (environment other) d (digestAddr d key buf tape)).take (width d.p) =
        sha3 (hashMode d.p) (hashPrefix d.mem key buf (blocks d tape) (lineCount d.mem)) := by
  intro other d seed key buf tape
  exact ⟨initial other d seed (width d.p) (by unfold spanSize; omega),
    stream other d key (fillSize d) (by unfold spanSize; omega),
    stream other d key d.n (by unfold spanSize; omega), commit other d key buf tape⟩

/-- Dropping i complete output blocks advances the state exactly i times. -/
private theorem advance (p : Profile) (key : Bytes) (i n : Nat) :
    (squeeze (fixed 24) (rate p) (shakeAt fixed p key 0).lanes (i * rate p + n)).drop
      (i * rate p) = squeeze (fixed 24) (rate p) (shakeAt fixed p key i).lanes n := by
  induction i generalizing n with
  | zero => rw [Nat.zero_mul, Nat.zero_add, List.drop_zero]
  | succ i ih =>
    have len : ((List.ofFn (shakeAt fixed p key i).lanes).take (rate p)).length = rate p :=
      rate_length p (shakeAt fixed p key i)
    rw [Nat.succ_mul, Nat.add_assoc, ← List.drop_drop, ih,
      squeeze_step _ _ _ _ (sizes p).1, List.drop_left' len]
    rfl

private theorem line_eq (other : QRCS.Quantitative.Environment) (d : Config)
    (key : Bytes) (i : Nat) (hi : i < lineCount d.mem) :
    blocks d (Quant.row (environment other) d (streamAddr d key)) i =
      fillBlock fixed d.p key i := by
  have h64 : 64 ≤ rate d.p := by cases d.p <;> decide
  have hm := Nat.mul_le_mul_right (rate d.p) hi
  rw [Nat.succ_mul] at hm
  have hn : i * rate d.p + 64 ≤ spanSize d := by unfold spanSize fillSize; omega
  rw [blocks, List.take_drop, stream other d key _ hn, shake, observe_eq, sponge,
    xrate, ← shakeAt_zero fixed d.p key, advance, squeeze_first _ _ _ _ h64,
    fillBlock, firstBlock, List.take_take, Nat.min_eq_left h64]

private theorem complete (p : Profile) (key : Bytes) (i n : Nat) :
    shakeBlocks fixed p key i n =
      squeeze (fixed 24) (rate p) (shakeAt fixed p key i).lanes (n * rate p) := by
  induction n generalizing i with
  | zero =>
    rw [shakeBlocks, Nat.zero_mul, squeeze_first _ _ _ _ (Nat.zero_le _), List.take_zero]
  | succ n ih =>
    rw [shakeBlocks, Nat.succ_mul, Nat.add_comm (n * rate p) (rate p),
      squeeze_step _ _ _ _ (sizes p).1, ih]
    rfl

private theorem expand_eq (p : Profile) (key : Bytes) (n : Nat) :
    expand fixed p key n = shake (xof p) key n := by
  have h := Nat.le_mul_of_pos_right n (sizes p).1
  rw [expand_prefix fixed p key n n h, complete, squeeze_prefix _ _ _ _ _ (sizes p).1
    (sizes p).2.1 h, shakeAt_zero, shake, observe_eq, sponge, xrate]

/-- Workspace lines skip the unused tail of each rate block. Output reads the
same stream from byte zero and truncates only at the caller's requested size. -/
theorem blockStream :
    ∀ (other : QRCS.Quantitative.Environment) (d : Config) (key : Bytes),
      (∀ i : Nat, i < lineCount d.mem →
        blocks d (Quant.row (environment other) d (streamAddr d key)) i =
          fillBlock fixed d.p key i) ∧
      (∀ n : Nat, expand fixed d.p key n = shake (xof d.p) key n) := by
  intro other d key
  exact ⟨line_eq other d key, expand_eq d.p key⟩

/-- Equal observations on visited lines suffice at every checkpoint. -/
private theorem checkpoints (m : Nat) (key buf : Bytes) (f g : Nat → Bytes) (n : Nat)
    (h : ∀ i : Nat, i < n → f i = g i) :
    afterLines m buf f n = afterLines m buf g n ∧
      hashPrefix m key buf f n = hashPrefix m key buf g n := by
  induction n with
  | zero => exact ⟨rfl, rfl⟩
  | succ n ih =>
    obtain ⟨mem, transcript⟩ := ih (fun i hi => h i (Nat.lt_succ_of_lt hi))
    have next : afterLines m buf f (n + 1) = afterLines m buf g (n + 1) := by
      rw [afterLines, afterLines, mem, h n (Nat.lt_succ_self n)]
    refine ⟨next, ?_⟩
    rw [hashPrefix, hashPrefix, transcript, next]

/-- A concrete pass uses each SHAKE block's 64-byte prefix for a scatter write.
Hash the ordered transcript with SHA3 and carry the updated memory forward. -/
def passes (d : Config) (key buf : Bytes) : Nat → Bytes
  | 0 => expand fixed d.p key d.n
  | n + 1 =>
    let f := fillBlock fixed d.p key
    let k := sha3 (hashMode d.p) (hashPrefix d.mem key buf f (lineCount d.mem))
    passes d k (afterLines d.mem buf f (lineCount d.mem)) n

private theorem stay (E : QRCS.Quantitative.Environment) (d : Config) (a : Address)
    (x : Bytes) : install (Quant.fixed E d) a x = Quant.fixed E d :=
  (Quant.interfaces.2.2.1 E d a x).1

private theorem reply (E : QRCS.Quantitative.Environment) (d : Config) (a : Address)
    (x : Bytes) : answer (Quant.fixed E d) a x = Quant.row E d a := rfl

private theorem execute (other : QRCS.Quantitative.Environment) (d : Config)
    (key buf : Bytes) (rest : List Bytes) :
    (chain d [] (Quant.fixed (environment other) d) key buf [] rest).output =
      passes d key buf rest.length := by
  induction rest generalizing key buf with
  | nil =>
    change (Quant.row (environment other) d (streamAddr d key)).take d.n =
      expand fixed d.p key d.n
    rw [stream other d key d.n (by unfold spanSize; omega), expand_eq]
  | cons next rest ih =>
    have eq := checkpoints d.mem key buf _ _ (lineCount d.mem) (line_eq other d key)
    rw [chain]
    dsimp only
    rw [stay, stay, reply, reply, commit, eq.1, eq.2, List.length_cons, passes]
    exact ih _ _

/-- The QSA-LEAN-07 quantitative release agrees with concrete SCB-04 operations.
Every pass starts with the previous pass's workspace, and the initial workspace
is zeroed exactly once. No ideal-distribution premise is used here. -/
theorem generation :
    ∀ (other : QRCS.Quantitative.Environment) (d : Config) (seed : Bytes),
      (Quant.release (environment other) d seed).output =
        passes d (cshake (xof d.p) seed scbName d.info (width d.p))
          (zeroWorkspace d.mem) d.cpu ∧
      (Quant.release (environment other) d seed).output.length = d.n := by
  intro other d seed
  refine ⟨?_, (Quant.interfaces.2.2.2.2.2.1 (environment other) d seed).2⟩
  change (chain d [] (Quant.fixed (environment other) d)
    ((Quant.row (environment other) d (startAddr d seed)).take (width d.p))
    (zeroWorkspace d.mem) [] (List.replicate d.cpu [])).output = _
  rw [execute, List.length_replicate, initial other d seed (width d.p) (by unfold spanSize; omega)]

end
end QRCS.Integration.Scb
