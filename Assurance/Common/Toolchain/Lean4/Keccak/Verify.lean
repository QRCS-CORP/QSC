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

import KeccakModes

/-! QSA-LEAN-10. Check all frozen propositions and their logical dependencies. -/

set_option autoImplicit false
namespace QRCS.Keccak
open QRCS.SCB

example :
    (∀ a : State, load (store a) = a) ∧
    (∀ s : QRCS.SCB.Lanes, store (load s) = s) ∧
    (∀ (s : QRCS.SCB.Lanes) (x y : Fin 5) (z b : Fin 8),
      (load s x y).getLsbD (8 * z.val + b.val) =
        (BitVec.ofFin (w := 8) (s (laneOffset x y z))).getLsbD b.val) := QRCS.Keccak.layout
#print axioms QRCS.Keccak.layout

example :
    offsets.length = 25 ∧ constants.length = 24 ∧
    (∀ x y : Fin 5, x.val + 5 * y.val < offsets.length ∧ shift x y < 64) ∧
    (∀ i : Fin 24, i.val < constants.length) ∧
    (∀ x y : Fin 5, dest (idx (x.val + 3 * y.val)) x = y) ∧
    (∀ (a : State) (x y : Fin 5), rhoPi a y (dest x y) =
      (a x y).rotateLeft (shift x y)) ∧
    (∀ (a : State) (i : Fin 24), iota i.val a 0 0 = a 0 0 ^^^ constants.getD i.val 0 ∧
      ∀ x y : Fin 5, ¬(x = 0 ∧ y = 0) → iota i.val a x y = a x y) := QRCS.Keccak.routing
#print axioms QRCS.Keccak.routing

example :
    (∀ (i : Fin 24) (a : State), roundExec i.val a =
      iota i.val (chi (piStep (rho (theta a))))) ∧
    (∀ (a : State) (n : Nat), n ≤ 24 →
      iterateRounds roundExec a n = iterateRounds roundSpec a n) ∧
    (∀ s : Lanes, load (fixed 24 s) = iterateRounds roundSpec (load s) 24) ∧
    (∀ (s : Fin 200 → BitVec 8) (i : Fin 200), (bitState s i).toFin =
      store (iterateRounds roundSpec (load (fun j => (s j).toFin)) 24) i) := QRCS.Keccak.permutation
#print axioms QRCS.Keccak.permutation

example :
    ∀ (f : Lanes → Lanes) (r : Nat) (s : Lanes), 0 < r → r ≤ 200 →
      (∀ n : Nat, (squeeze f r s n).length = n) ∧
      (∀ m n : Nat, m ≤ n → (squeeze f r s n).take m = squeeze f r s m) ∧
      (∀ n : Nat, n ≤ r → squeeze f r s n = (List.ofFn s).take n) ∧
      (∀ n : Nat, squeeze f r s (r + n) =
        (List.ofFn s).take r ++ squeeze f r (f s) n) := QRCS.Keccak.squeezing
#print axioms QRCS.Keccak.squeezing

example :
    ∀ (K : QRCS.SCB.Keccak) (r : Nat) (d : Octet) (x : Bytes) (parts : List Bytes)
      (n : Nat), 0 < r → d.val < 128 → parts.flatten = x →
      parts.foldl (feed K r) fresh = feed K r fresh x ∧
      finalizeBytes K r d (parts.foldl (feed K r) fresh) = feed K r fresh (finish r d x) ∧
      (finalizeBytes K r d (parts.foldl (feed K r) fresh)).pending = [] ∧
      squeeze (K 24) r (finalizeBytes K r d (parts.foldl (feed K r) fresh)).lanes n =
        sponge K r d x n ∧
      (finish r d x).length = (x.length / r + 1) * r ∧
      (finish r d x).length % r = 0 ∧
      (n ≤ r → sponge K r d x n = firstBytes K r n (finish r d x)) := QRCS.Keccak.absorption
#print axioms QRCS.Keccak.absorption

example :
    ∀ (r : Nat) (x : Bytes), 0 < r →
      (0x06 : Octet).val < 128 ∧ (0x1f : Octet).val < 128 ∧
      finish r 0x06 x ≠ finish r 0x1f x ∧
      (x.length % r + 1 = r →
        finish r 0x06 x = x ++ [0x86] ∧ finish r 0x1f x = x ++ [0x9f]) ∧
      (x.length % r + 1 < r →
        finish r 0x06 x = x ++ ([0x06] ++ List.replicate (r - x.length % r - 2) 0 ++ [0x80]) ∧
        finish r 0x1f x = x ++ ([0x1f] ++ List.replicate (r - x.length % r - 2) 0 ++ [0x80])) ∧
      (x.length % r = 0 →
        (finish r 0x06 x).length = x.length + r ∧
        (finish r 0x1f x).length = x.length + r) := QRCS.Keccak.delimiters
#print axioms QRCS.Keccak.delimiters

example :
    (hashRate .sha224, digestBytes .sha224) = (144, 28) ∧
    (hashRate .sha256, digestBytes .sha256) = (136, 32) ∧
    (hashRate .sha384, digestBytes .sha384) = (104, 48) ∧
    (hashRate .sha512, digestBytes .sha512) = (72, 64) ∧
    (hashRate .qsc128, digestBytes .qsc128) = (168, 16) ∧
    xofRate .shake128 = 168 ∧ xofRate .shake256 = 136 ∧ xofRate .qsc512 = 72 ∧
    (∀ p : HashMode, 0 < digestBytes p ∧ digestBytes p ≤ hashRate p ∧
      hashRate p + 2 * digestBytes p = 200) ∧
    (∀ p : XofMode, 0 < xofRate p ∧ xofRate p < 200) := QRCS.Keccak.profiles
#print axioms QRCS.Keccak.profiles

example :
    ∀ (p : HashMode) (x : Bytes) (parts : List Bytes), parts.flatten = x →
      (sha3 p x).length = digestBytes p ∧
      sha3 p x = firstBytes fixed (hashRate p) (digestBytes p) (finish (hashRate p) 0x06 x) ∧
      sha3 p x = (List.ofFn (finalizeBytes fixed (hashRate p) 0x06
        (parts.foldl (feed fixed (hashRate p)) fresh)).lanes).take (digestBytes p) := QRCS.Keccak.hashes
#print axioms QRCS.Keccak.hashes

example :
    ∀ (p : XofMode) (x : Bytes) (m n : Nat),
      (shake p x n).length = n ∧
      (m ≤ n → (shake p x n).take m = shake p x m) ∧
      (n ≤ xofRate p → shake p x n =
        firstBytes fixed (xofRate p) n (finish (xofRate p) 0x1f x)) ∧
      (∀ parts : List Bytes, parts.flatten = x →
        shake p x n = squeeze keccakF (xofRate p)
          (finalizeBytes fixed (xofRate p) 0x1f
            (parts.foldl (feed fixed (xofRate p)) fresh)).lanes n) := QRCS.Keccak.xofs
#print axioms QRCS.Keccak.xofs

end QRCS.Keccak
