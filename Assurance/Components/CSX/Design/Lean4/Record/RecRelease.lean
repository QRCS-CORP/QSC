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

import RecHistory

/-! CSX-04. A caller releases at checkpoints and stops on the first failed call. -/
set_option autoImplicit false
namespace QRCS.CSX.Record
open QRCS.CSX.Counter

/-- The output log contains only bytes already released to the application.
    A failed call terminates this caller's history and discards the pending buffer.
    The API-level distinction between denial and disposal remains visible in receive. -/
def runCaller (k : Suite) (b : Peer) (z : Context) (held : List Byte) :
    List Packet → List Byte × Option (Context × List Byte)
  | [] => ([], some (z, held))
  | w :: ws =>
    match receive k b z w with
    | .ok x u =>
      let r := runCaller k b u (pending held x) ws
      (publish held x ++ r.1, r.2)
    | _ => ([], none)

/-- An accepted prefix preserves both the released output and the precise
    continuation used to verify the next checkpoint. -/
theorem continue_after (k : Suite) (b : Peer) (z : Context) (held : List Byte)
    (ws tail : List Packet) (r : Received) (ok : decryptLog k b z held ws = some r) :
    let next := runCaller k b r.last r.quarantine tail
    runCaller k b z held (ws ++ tail) = (r.released ++ next.1, next.2) := by
  induction ws generalizing z held r with
  | nil =>
    rw [decryptLog] at ok
    cases ok
    simp
  | cons w ws ih =>
    rw [decryptLog] at ok
    rw [List.cons_append, runCaller]
    split at ok
    · rename_i x u accepted
      rw [accepted]
      simp only [deliver] at ok
      cases hs : decryptLog k b u (pending held x) ws with
      | none => rw [hs] at ok; contradiction
      | some rest =>
        rw [hs] at ok
        cases ok
        simp only [ih _ _ _ hs, List.append_assoc]
    · contradiction

/-- After any successful prefix, an admitted final call with a different code
    leaves the current output untouched. Neither quarantined data nor any
    following packet is released, even if a later packet would be valid. -/
theorem bad_after_prefix (k : Suite) (b : Peer) (z : Context) (held : List Byte)
    (ws tail : List Packet) (r : Received) (ct code old : List Byte)
    (ok : decryptLog k b z held ws = some r)
    (h : allowed k b r.last (.chunk ct true) = true)
    (bad : code ≠ expectedCode k r.last ct) :
    let w : Packet := ⟨.chunk ct true, code⟩
    let fail := receive k b r.last w
    fail = .disposed ∧ written old fail = old ∧ deliver r.quarantine fail = ([], []) ∧
    runCaller k b z held (ws ++ w :: tail) = (r.released, none) := by
  obtain ⟨no, same, dropped⟩ := mismatch k b _ _ _ old r.quarantine h bad
  refine ⟨no, same, dropped, ?_⟩
  rw [continue_after _ _ _ _ _ _ _ ok]
  simp only [runCaller, no, List.append_nil]

/-- Rejecting a zero payload is independent of the checkpoint flag or tag. -/
theorem empty_denied (k : Suite) (b : Peer) (z : Context) (q : Bool)
    (code held old : List Byte) :
    let r := receive k b z ⟨.chunk [] q, code⟩
    r = .denied z ∧ written old r = old ∧ deliver held r = ([], []) ∧
    send k b z (.chunk [] q) = none := by
  apply early_reject
  simp [allowed, check]

end QRCS.CSX.Record
