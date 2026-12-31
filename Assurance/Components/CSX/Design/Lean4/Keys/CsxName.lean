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

import CsxLoad
set_option autoImplicit false

namespace QRCS.CSX.KeyModel


def defaultName : List Octet :=
  [67, 83, 88, 53, 49, 50, 45, 75, 77, 65, 67, 53, 49, 50]

def effectiveName (info : List Octet) : List Octet :=
  if info = [] then defaultName else info.take 14 ++ List.replicate (14 - info.length) 0

/-- Read one byte of the zero-initialized name buffer after the bounded copy in
    qsc_csx_initialize. Empty input selects all fourteen bytes of csx_name. -/
def nameBuffer (info : List Octet) (i : Fin 14) : Octet :=
  if info.length = 0 then defaultName[i.val]'(by simp [defaultName])
  else if h : i.val < min info.length 14 then info[i.val]'(by omega)
  else 0

/-- The default name is the fourteen ASCII bytes of CSX512-KMAC512. -/
theorem emptyName : List.ofFn (nameBuffer []) = defaultName := by decide

/-- Each index of the concrete buffer agrees with the list specification.
    Copied indices are inside the input. Unwritten indices retain zero. -/
theorem nameMatches (info : List Octet) :
    List.ofFn (nameBuffer info) = effectiveName info := by
  by_cases he : info = []
  · subst info
    exact emptyName
  have hn : info.length ≠ 0 := by simpa using he
  rw [effectiveName, ite_eq_right he]
  apply List.ext_getElem
  · rw [List.length_ofFn, List.length_append, List.length_take, List.length_replicate]
    omega
  intro i hi _
  rw [List.getElem_ofFn, nameBuffer, ite_eq_right hn]
  by_cases h : i < min info.length 14
  · have hp : i < (info.take 14).length := by rw [List.length_take]; omega
    rw [dite_eq_left h, List.getElem_append_left hp, List.getElem_take]
  · have hp : (info.take 14).length ≤ i := by rw [List.length_take]; omega
    rw [dite_eq_right h, List.getElem_append_right hp, List.getElem_replicate]

/-- Nonempty short names retain the entire input and a zero suffix. -/
theorem shortName (info : List Octet) (hne : info ≠ []) (hlt : info.length < 14) :
    List.ofFn (nameBuffer info) = info ++ List.replicate (14 - info.length) 0 := by
  rw [nameMatches, effectiveName, ite_eq_right hne, List.take_of_length_le (Nat.le_of_lt hlt)]

/-- A full-width name is copied unchanged. -/
theorem exactName (info : List Octet) (he : info.length = 14) :
    List.ofFn (nameBuffer info) = info := by
  have hn : info ≠ [] := by intro h; simp [h] at he
  rw [nameMatches, effectiveName, ite_eq_right hn, List.take_of_length_le (Nat.le_of_eq he), he]
  simp

/-- Additional bytes beyond the name width do not enter the buffer. -/
theorem longName (info : List Octet) (hgt : 14 < info.length) :
    List.ofFn (nameBuffer info) = info.take 14 := by
  have hn : info ≠ [] := by intro h; simp [h] at hgt
  rw [nameMatches, effectiveName, ite_eq_right hn, Nat.sub_eq_zero_of_le (Nat.le_of_lt hgt)]
  simp

/-- A trailing zero in a short input can also be supplied by the padding. -/
theorem nameAlias : ∃ a b : List Octet, a ≠ b ∧ nameBuffer a = nameBuffer b := by
  refine ⟨[65], [65, 0], by decide, funext ?_⟩
  show ∀ i : Fin 14, nameBuffer [65] i = nameBuffer [65, 0] i
  decide

end QRCS.CSX.KeyModel
