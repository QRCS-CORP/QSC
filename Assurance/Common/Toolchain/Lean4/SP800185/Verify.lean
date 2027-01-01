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

import SpFields

/-! QSA-LEAN-11. Exact independent type bindings and dependency reports. -/

set_option autoImplicit false
namespace QRCS.SP800185
open QRCS.SCB QRCS.Keccak

example :
    (∀ n : Nat, n < 2^64 →
      ∃ (k : Octet) (ds : Bytes), leftEncode n = k :: ds ∧ rightEncode n = ds ++ [k] ∧
        k.val = ds.length ∧ 1 ≤ k.val ∧ k.val ≤ 8 ∧ readBE ds = n ∧ n < 256^k.val ∧
        (∀ w : Nat, 0 < w → n < 256^w → k.val ≤ w)) ∧
    (∀ (n : Nat) (t : Bytes), n < 2^64 →
      splitLeft (leftEncode n ++ t) = (n, t) ∧ splitRight (t ++ rightEncode n) = (t, n)) ∧
    (∀ n m : Nat, n < 2^64 → m < 2^64 → rightEncode n = rightEncode m → n = m) ∧
    leftEncode 0 = [1, 0] ∧ rightEncode 0 = [0, 1] ∧ rightEncode 256 = [1, 0, 2] := QRCS.SP800185.integerEncoding
#print axioms QRCS.SP800185.integerEncoding

example :
    (∀ x t : Bytes, x.length * 8 < 2^64 →
      splitString (encodeString x ++ t) = (x, t)) ∧
    (∀ x y a b : Bytes, x.length * 8 < 2^64 → y.length * 8 < 2^64 →
      encodeString x ++ a = encodeString y ++ b → x = y ∧ a = b) ∧
    (∀ n s m u a b : Bytes, n.length * 8 < 2^64 → s.length * 8 < 2^64 →
      m.length * 8 < 2^64 → u.length * 8 < 2^64 →
      encodeString n ++ encodeString s ++ a = encodeString m ++ encodeString u ++ b →
      n = m ∧ s = u ∧ a = b) := QRCS.SP800185.stringFraming
#print axioms QRCS.SP800185.stringFraming

example :
    ∀ (r : Nat) (x : Bytes), 0 < r →
      (bytepad r x).length % r = 0 ∧
      (leftEncode r ++ x).length ≤ (bytepad r x).length ∧
      (bytepad r x).length < (leftEncode r ++ x).length + r ∧
      bytepad r x = (leftEncode r ++ x) ++
        List.replicate ((bytepad r x).length - (leftEncode r ++ x).length) 0 ∧
      (bytepad r x = leftEncode r ++ x ↔ (leftEncode r ++ x).length % r = 0) ∧
      (∀ t : Bytes, (bytepad r x ++ t).take (leftEncode r ++ x).length = leftEncode r ++ x) ∧
      (∀ (d : Octet) (t : Bytes), finish r d (bytepad r x ++ t) =
        bytepad r x ++ finish r d t) := QRCS.SP800185.bytePadding
#print axioms QRCS.SP800185.bytePadding

example :
    ∀ (K : QRCS.SCB.Keccak) (r : Nat) (x name custom : Bytes), 0 < r →
      (plain name custom = true ↔ name = [] ∧ custom = []) ∧
      absorbCustom K r name custom = feed K r fresh (header r name custom) ∧
      (absorbCustom K r name custom).pending = [] ∧
      beginXof K r x name custom = feed K r fresh (csInput r x name custom) ∧
      (beginXof K r x name custom).pending = [] := QRCS.SP800185.initialization
#print axioms QRCS.SP800185.initialization

example :
    ∀ (p : XofMode) (x name custom : Bytes) (n : Nat),
      cshake p x [] [] n = shake p x n ∧
      (plain name custom = false →
        cshake p x name custom n =
          sponge fixed (xofRate p) 0x04 (header (xofRate p) name custom ++ x) n) ∧
      cshake p x scbName custom n =
        squeeze keccakF (xofRate p)
          (feed fixed (xofRate p) fresh (initBytes (xofRate p) x custom)).lanes n := QRCS.SP800185.specialization
#print axioms QRCS.SP800185.specialization

example :
    ∀ (p : XofMode) (x name custom : Bytes) (m n : Nat),
      (cshake p x name custom n).length = n ∧
      (m ≤ n → (cshake p x name custom n).take m = cshake p x name custom m) ∧
      (n ≤ xofRate p → cshake p x name custom n =
        firstBytes fixed (xofRate p) n (csInput (xofRate p) x name custom)) := QRCS.SP800185.csOutput
#print axioms QRCS.SP800185.csOutput

example :
    ∀ (K : QRCS.SCB.Keccak) (r : Nat) (key custom : Bytes), 0 < r →
      header r kmacName custom = bytepad r (encodeString [75, 77, 65, 67] ++ encodeString custom) ∧
      (header r kmacName custom).length % r = 0 ∧
      (keyBlock r key).length % r = 0 ∧
      setup K r key custom = feed K r fresh (header r kmacName custom ++ keyBlock r key) ∧
      (setup K r key custom).pending = [] := QRCS.SP800185.keySetup
#print axioms QRCS.SP800185.keySetup

example :
    ∀ (K : QRCS.SCB.Keccak) (r : Nat) (key x custom : Bytes) (parts : List Bytes)
      (bits : Nat), 0 < r → parts.flatten = x →
      macEnd K r key custom parts bits =
        beginXof K r (macBody r key x bits) kmacName custom ∧
      macEnd K r key custom parts bits =
        feed K r fresh (header r kmacName custom ++ finish r 0x04 (macBody r key x bits)) ∧
      (macEnd K r key custom parts bits).pending = [] := QRCS.SP800185.macStreaming
#print axioms QRCS.SP800185.macStreaming

example :
    ∀ (p : XofMode) (key x custom : Bytes) (parts : List Bytes) (n : Nat), parts.flatten = x →
      kmac p key x custom n =
        squeeze keccakF (xofRate p) (macEnd fixed (xofRate p) key custom parts (n * 8)).lanes n ∧
      kmacXof p key x custom n =
        squeeze keccakF (xofRate p) (macEnd fixed (xofRate p) key custom parts 0).lanes n := QRCS.SP800185.macConcrete
#print axioms QRCS.SP800185.macConcrete

example :
    ∀ (p : XofMode) (key x custom : Bytes) (m n : Nat),
      (kmac p key x custom n).length = n ∧
      (kmacXof p key x custom n).length = n ∧
      (m ≤ n → (kmacXof p key x custom n).take m = kmacXof p key x custom m) ∧
      kmac p key x custom 0 = [] ∧ kmacXof p key x custom 0 = [] := QRCS.SP800185.macOutput
#print axioms QRCS.SP800185.macOutput

example :
    ∀ (r : Nat) (a b c d : Bytes), 0 < r →
      a.length * 8 < 2^64 → b.length * 8 < 2^64 →
      c.length * 8 < 2^64 → d.length * 8 < 2^64 →
      (header r a b = header r c d → a = c ∧ b = d) ∧
      (keyBlock r a = keyBlock r c → a = c) := QRCS.SP800185.fieldBinding
#print axioms QRCS.SP800185.fieldBinding

example :
    ∀ (r : Nat) (key x y : Bytes) (n m : Nat), n * 8 < 2^64 → m * 8 < 2^64 →
      splitRight (macBody r key x (n * 8)) = (keyBlock r key ++ x, n * 8) ∧
      (macBody r key x (n * 8) = macBody r key y (m * 8) ↔ x = y ∧ n = m) ∧
      (0 < n → macBody r key x (n * 8) ≠ macBody r key y 0) := QRCS.SP800185.lengthBinding
#print axioms QRCS.SP800185.lengthBinding

example :
    ∀ (w : Host) (n : Nat),
      (n ≤ limit w / 8 ↔ n * 8 ≤ limit w) ∧
      (limit w / 8 + 1) * 8 > limit w ∧
      (n ≤ limit w / 8 → n * 8 < 2^64 ∧
        2 ≤ (rightEncode (n * 8)).length ∧
        (rightEncode (n * 8)).length ≤ (match w with | .w32 => 5 | .w64 => 9)) := QRCS.SP800185.hostBounds
#print axioms QRCS.SP800185.hostBounds

example :
    ∀ (p : XofMode) (pos bits : Nat), pos < xofRate p → bits < 2^64 →
      let t := rightEncode bits
      let r := xofRate p
      t.length ≤ 9 ∧
      t.take (r - pos) ++ t.drop (r - pos) = t ∧
      (pos + t.length < r →
        t.drop (r - pos) = [] ∧ (pos + t.length) % r = pos + t.length) ∧
      (r ≤ pos + t.length →
        (t.take (r - pos)).length = r - pos ∧
        (t.drop (r - pos)).length < r ∧
        (pos + t.length) % r = (t.drop (r - pos)).length) ∧
      (pos + t.length = r → t.drop (r - pos) = [] ∧ (pos + t.length) % r = 0) := QRCS.SP800185.trailerSplit
#print axioms QRCS.SP800185.trailerSplit

end QRCS.SP800185
