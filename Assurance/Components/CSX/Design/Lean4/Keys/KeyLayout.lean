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

import CsxInit

/-! QSA-LEAN-04. CSX-02, exact key layout for both authenticated profiles. -/
set_option autoImplicit false
namespace QRCS.CSX
open KeyModel

/-- The name buffer, two successive full-rate squeezes, the two key recipients
and both state-loading paths agree with the flat byte specification. -/
theorem keyLayout :
    (∀ info : List Octet, List.ofFn (nameBuffer info) = effectiveName info) ∧
    (List.ofFn (nameBuffer []) = defaultName) ∧
    (∀ info : List Octet, info ≠ [] → info.length < 14 →
      List.ofFn (nameBuffer info) = info ++ List.replicate (14 - info.length) 0) ∧
    (∀ info : List Octet, info.length = 14 → List.ofFn (nameBuffer info) = info) ∧
    (∀ info : List Octet, 14 < info.length → List.ofFn (nameBuffer info) = info.take 14) ∧
    (∃ a b : List Octet, a ≠ b ∧ nameBuffer a = nameBuffer b) ∧
    (∀ (master : Key) (info : List Octet),
      request master info = ⟨72, master, effectiveName info, []⟩ ∧
      (request master info).name.length = 14 ∧ (List.ofFn master).length = 64) ∧
    (∀ s : Octets, extract s = ⟨atOffset s 0, atOffset s 72, 144⟩) ∧
    (∀ (s : Octets) (i : Fin 64),
      (extract s).cipher i = s i.val ∧ (extract s).mac i = s (72 + i.val)) ∧
    (∀ s : Octets, List.ofFn (extract s).cipher = (material s).take 64 ∧
      List.ofFn (extract s).mac = (material s).drop 72) ∧
    (∀ (i j : Fin 64) (b : Fin 8),
      i.val < 64 + b.val ∧ 64 + b.val < 72 + j.val ∧
      72 + j.val < 136 + b.val ∧ 136 + b.val < 144) ∧
    (∀ s t : Octets, extract s = extract t ↔
      ∀ j, j < 64 ∨ (72 ≤ j ∧ j < 136) → s j = t j) ∧
    (∀ (x : Fin 8 → Octet) (b : Fin 8), byteAt (loadLE x) b = x b) ∧
    (∀ (k : Key) (nonce : Nonce) (i : Fin 16) (b : Fin 8),
      byteAt (loadKey k nonce i) b = copyByte k nonce ⟨8 * i.val + b.val, by omega⟩) ∧
    (∀ (k : Key) (nonce : Nonce), Layout (loadKey k nonce) k nonce) ∧
    (∀ (gen : Derive) (master : Key) (nonce : Nonce) (info : List Octet),
      SetupSpec 20 gen master nonce info (setup .csx20 gen master nonce info)) ∧
    (∀ (gen : Derive) (master : Key) (nonce : Nonce) (info : List Octet),
      SetupSpec 40 gen master nonce info (setup .csx40 gen master nonce info)) ∧
    (∀ (p : Profile) (gen : Derive) (master : Key) (nonce : Nonce) (a b : List Octet),
      effectiveName a = effectiveName b →
      setup p gen master nonce a = setup p gen master nonce b) ∧
    (∀ (gen : Derive) (master : Key) (nonce : Nonce) (info : List Octet),
      let a := setup .csx20 gen master nonce info
      let b := setup .csx40 gen master nonce info
      a.state = b.state ∧ a.kmac = b.kmac ∧ a.count = 20 ∧ b.count = 40) ∧
    (let d := extract (fun i => BitVec.ofNat 8 i)
     d.cipher 0 = 0 ∧ d.cipher 63 = 63 ∧ d.mac 0 = 72 ∧ d.mac 63 = 135 ∧
     d.consumed = 144 ∧ ∃ s : Octets, (extract s).cipher = (extract s).mac) ∧
    (nameBuffer [65] 1 = 0 ∧ nameBuffer (List.replicate 13 65) 13 = 0 ∧
      nameBuffer (List.replicate 14 65) 13 = 65 ∧
      List.ofFn (nameBuffer (List.replicate 14 65 ++ [66])) = List.replicate 14 65) ∧
    (∀ p : Profile, ∃ (gen : Derive) (master : Key) (nonce : Nonce) (info : List Octet),
      SetupSpec (rounds p) gen master nonce info (setup p gen master nonce info) ∧
      (setup p gen master nonce info).kmac.key 0 = 72 ∧
      byteAt ((setup p gen master nonce info).state 12) 0 = 42) := by
  refine ⟨nameMatches, emptyName, shortName, exactName, longName, nameAlias, requestExact,
    sliceValues, eachByte, referenceSlices, positionBounds, usedOnly, loadLE_byte,
    loadKey_copy, loadKey_exact, setupExact .csx20, setupExact .csx40,
    sameDomain, profileInputs, endpoints, by decide, ?_⟩
  intro p
  let gen : Derive := fun _ i => BitVec.ofNat 8 i
  let master : Key := fun _ => 0
  let nonce : Nonce := fun _ => 42
  refine ⟨gen, master, nonce, [], setupExact p gen master nonce [], rfl, ?_⟩
  exact ((setupExact p gen master nonce []).2.1.2.2.1 0 0)

end QRCS.CSX
