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

import KeySchedule

/-! QSA-LEAN-03. RCS-02, exact authenticated stream slices and key representations. -/

set_option autoImplicit false
namespace QRCS.RCS
open Model Derivation

/-- For all four profiles, every stream and every round-key index, the
two storage layouts recover the same contiguous schedule. The next whole
squeeze supplies the KMAC key. No distributional assumption is required. -/
theorem keyLayout :
    (∀ ext : Bool, ∀ n : Nat, ∀ p : Profile,
      selectProfile ext n = some p ↔ ext = isExtended p ∧ n = keyBytes p) ∧
    (∀ f : Xof, ∀ ext : Bool, ∀ key info : List Byte,
      initializeKeys f ext key info = none ↔ key.length ≠ 32 ∧ key.length ≠ 64) ∧
    (∀ s : Stream, ∀ r : Nat, ∀ hr : 0 < r, ∀ pos n : Nat,
      (copyLoop s r hr pos n).data = segment s pos n ∧
      (copyLoop s r hr pos n).count = (n + r - 1) / r) ∧
    (∀ x : Fin 4 → Byte, ∀ r : Fin 4, storeBE (loadBE x) r = x r) ∧
    (∀ p : Profile,
      (expanded p, macOffset p, blocksNeeded p, macOffset p - expanded p,
        rate p, keyBytes p, macBytes p, tagBytes p) = expectedLayout p ∧
      (derivationName p).length = 17 ∧ derivationName p = referenceName (keyBytes p) ∧
      (∀ f : Xof, ∀ key info : List Byte, key.length = keyBytes p →
        initializeKeys f (isExtended p) key info =
          some (derive p (f (rate p) key (referenceName key.length) info))) ∧
      (rounds p + 1) * (32 / 4) * 4 = expanded p ∧
      (rounds p + 1) * (32 / 16) * 16 = expanded p ∧
      expanded p ≤ macOffset p ∧ macOffset p < expanded p + rate p ∧
      macOffset p % rate p = 0 ∧ macBytes p ≤ rate p ∧
      (∀ output : Stream, (fullTag p output).length = tagBytes p ∧
        tagBytes p = keyBytes p ∧ macBytes p = keyBytes p) ∧
      (∀ n : Nat, n < expanded p →
        ∃ i : Fin (rounds p + 1), ∃ j : Fin 32, 32 * i.val + j.val = n ∧
          ∀ a : Fin (rounds p + 1), ∀ b : Fin 32, 32 * a.val + b.val = n → a = i ∧ b = j) ∧
      (∀ i j : Nat, i < expanded p → j < macBytes p →
        i < macOffset p + j ∧ macOffset p + j < macOffset p + rate p) ∧
      ∀ s : Stream,
        (derive p s).roundData.length = expanded p ∧
        (derive p s).macStart = macOffset p ∧
        (derive p s).macKey.length = macBytes p ∧
        (derive p s).afterMac = macOffset p + rate p ∧
        (derive p s).roundData = (referenceBytes p s).take (expanded p) ∧
        (derive p s).macKey = (referenceBytes p s).drop (macOffset p) ∧
        (∀ i < expanded p, (derive p s).roundData[i]? = some (s i)) ∧
        (∀ j < macBytes p, (derive p s).macKey[j]? = some (s (macOffset p + j))) ∧
        (∀ i : Fin (rounds p + 1),
          (∀ w : Fin 8, ∀ b : Fin 4, 4 * (8 * i.val + w.val) + b.val < (derive p s).roundData.length) ∧
          (∀ l : Fin 2, ∀ b : Fin 16, 16 * (2 * i.val + l.val) + b.val < (derive p s).roundData.length) ∧
          ∀ j : Fin 32, 32 * i.val + j.val < expanded p ∧
            scalarKeys p s i j = s (32 * i.val + j.val) ∧
            vectorKeys p s i j = s (32 * i.val + j.val)) ∧
        ∀ t : Stream, (∀ i < expanded p, s i = t i) →
          (∀ j < macBytes p, s (macOffset p + j) = t (macOffset p + j)) → derive p s = derive p t) := by
  refine ⟨select_iff, invalid_length, ?_, word_roundtrip, ?_⟩
  · intro s r hr pos n
    exact ⟨(copy_invariant s r hr pos n).1, copy_count s r hr pos n⟩
  · intro p
    obtain ⟨_, fits, lo, hi, align, _⟩ := profile_bounds p
    obtain ⟨scalar, vector⟩ := storage_sizes p
    obtain ⟨len, name⟩ := name_spec p
    refine ⟨profile_sizes p, len, name, fun f => initialize_eq f p, scalar, vector,
      lo, hi, align, fits, tag_length p, round_coverage p, separated p, ?_⟩
    intro s
    obtain ⟨size, cursor, mlen, endPos⟩ := derive_lengths p s
    obtain ⟨rdata, mdata⟩ := reference_slices p s
    refine ⟨size, cursor, mlen, endPos, rdata, mdata, read_schedule p s, read_mac p s,
      ?_, unused_irrelevant p s⟩
    intro i
    obtain ⟨words, lanes⟩ := storage_bounds p s i
    exact ⟨words, lanes, round_read p s i⟩

end QRCS.RCS
