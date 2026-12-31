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

import CsxName
import CsxSqueeze

/-! CSX-02. Model the admitted authenticated initialization path with typed key and nonce. -/
set_option autoImplicit false
namespace QRCS.CSX.KeyModel

inductive Profile where
  | csx20
  | csx40

def rounds : Profile → Nat
  | .csx20 => 20
  | .csx40 => 40

/-- cSHAKE input fields, in call order. The stream implementation stays abstract. -/
structure Request where
  rate : Nat
  master : Key
  name : List Octet
  custom : List Octet

abbrev Derive := Request → Octets

def request (master : Key) (info : List Octet) : Request :=
  ⟨72, master, List.ofFn (nameBuffer info), []⟩

def derivedStream (gen : Derive) (master : Key) (info : List Octet) : Octets :=
  gen ⟨72, master, effectiveName info, []⟩

structure MacInput where
  rate : Nat
  key : Key
  custom : List Octet

/-- Observations at the cipher load and KMAC call, before local buffers are erased. -/
structure Setup where
  count : Nat
  state : State
  kmac : MacInput
  consumed : Nat

def setup (p : Profile) (gen : Derive) (master : Key) (nonce : Nonce)
    (info : List Octet) : Setup :=
  let keys := extract (gen (request master info))
  ⟨rounds p, loadKey keys.cipher nonce, ⟨72, keys.mac, []⟩, keys.consumed⟩

theorem requestExact (master : Key) (info : List Octet) :
    request master info = ⟨72, master, effectiveName info, []⟩ ∧
    (request master info).name.length = 14 ∧ (List.ofFn master).length = 64 := by
  unfold request
  exact ⟨by rw [nameMatches], List.length_ofFn, List.length_ofFn⟩

/-- A flat stream and independent per-lane layout specify the observed arguments. -/
def SetupSpec (n : Nat) (gen : Derive) (master : Key) (nonce : Nonce)
    (info : List Octet) (obs : Setup) : Prop :=
  let s := derivedStream gen master info
  obs.count = n ∧ Layout obs.state (fun i => s i.val) nonce ∧
    obs.kmac.rate = 72 ∧ obs.kmac.custom = [] ∧
    (∀ i, obs.kmac.key i = s (72 + i.val)) ∧
    (List.ofFn obs.kmac.key).length = 64 ∧ obs.consumed = 144

theorem setupExact (p : Profile) (gen : Derive) (master : Key) (nonce : Nonce)
    (info : List Octet) :
    SetupSpec (rounds p) gen master nonce info (setup p gen master nonce info) := by
  unfold setup
  rw [(requestExact master info).1]
  let s := derivedStream gen master info
  have h : (extract s).cipher = fun i => s i.val := funext fun i => (eachByte s i).1
  have a : Layout (loadKey (extract s).cipher nonce) (fun i => s i.val) nonce := by
    rw [← h]
    exact loadKey_exact _ _
  exact ⟨rfl, a, rfl, rfl, fun i => (eachByte s i).2, List.length_ofFn, rfl⟩

/-- For a fixed profile, key and nonce, the raw input is used only through its effective name. -/
theorem sameDomain (p : Profile) (gen : Derive) (master : Key) (nonce : Nonce)
    (a b : List Octet) (h : effectiveName a = effectiveName b) :
    setup p gen master nonce a = setup p gen master nonce b := by
  unfold setup
  rw [(requestExact master a).1, (requestExact master b).1, h]

/-- The round selector is not an extra argument to cSHAKE. -/
theorem profileInputs (gen : Derive) (master : Key) (nonce : Nonce) (info : List Octet) :
    let a := setup .csx20 gen master nonce info
    let b := setup .csx40 gen master nonce info
    a.state = b.state ∧ a.kmac = b.kmac ∧ a.count = 20 ∧ b.count = 40 :=
  ⟨rfl, rfl, rfl, rfl⟩

end QRCS.CSX.KeyModel
