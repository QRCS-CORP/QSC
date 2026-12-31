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

import GenRun

/-! QSA-LEAN-02. SCB-04 proves successful and failed generation outcomes. -/

set_option autoImplicit false
namespace QRCS.SCB
open Model

/-- At every line prefix the live workspace and the incremental sponge
match the indexed history. A completed pass commits exactly one new key.
Allocation failures return the original output. Successful generation
writes precisely the requested prefix of the final key's SHAKE stream. -/
theorem generation :
    ∀ (K : Keccak) (p : Profile) (w : Host) (s : State) (out : Bytes) (n : Nat),
    live s p → 0 < n → n ≤ limit w → n ≤ out.length →
    history K p s 0 = ⟨s, List.replicate (workspace s.memory) 0⟩ ∧
    (∀ j, j ≤ s.cpu →
      let f := history K p s j
      live f.ctx p ∧ f.ctx.cpu = s.cpu ∧ f.ctx.memory = s.memory ∧
        f.ctx.cache.drop f.ctx.klen = s.cache.drop s.klen ∧
        f.buf.length = workspace s.memory) ∧
    (∀ j, j < s.cpu →
      let f := history K p s j
      let m := f.ctx.memory
      let blocks := fillBlock K p f.ctx.key
      let msg := hashPrefix m f.ctx.key f.buf blocks (lineCount m)
      let g := history K p s (j+1)
      g.buf = afterLines m f.buf blocks (lineCount m) ∧
      g.ctx.key = firstBytes K (rate p) (width p) (finish (rate p) 0x06 msg)) ∧
    (∀ key : Bytes, shakeAt K p key 0 = feed K (rate p) fresh (finish (rate p) 0x1f key)) ∧
    (∀ (key buf : Bytes) (table : Nat → Nat), buf.length = workspace s.memory →
      populated s.memory table → ∀ t, t ≤ lineCount s.memory →
        let blocks := fillBlock K p key
        let mem := afterLines s.memory buf blocks t
        let msg := hashPrefix s.memory key buf blocks t
        runLines K p s.memory table key buf (feed K (rate p) fresh key) t =
          ⟨mem, feed K (rate p) fresh msg, shakeAt K p key t⟩ ∧
        mem.length = workspace s.memory ∧
        (∀ i, i < lineCount s.memory → lineSlice mem (scatter s.memory i) =
          (if i < t then blocks i else lineSlice buf (scatter s.memory i))) ∧
        msg.length = key.length + 16 * t + (t / 4096) * workspace s.memory) ∧
    (∀ (key buf : Bytes) (i : Nat), i < lineCount s.memory →
      let blocks := fillBlock K p key
      let fields := hashPrefix s.memory key buf blocks i ++ indexLE64 i ++
        indexLE64 (scatter s.memory i)
      hashPrefix s.memory key buf blocks (i+1) =
        (if (i+1) % 4096 = 0 then fields ++ afterLines s.memory buf blocks (i+1)
         else fields)) ∧
    (∀ (tables : Tables) (ok : Nat → Bool) (j : Nat), j ≤ s.cpu →
      completed s.memory tables ok j →
      drive K p s tables ok j = ⟨true, j, history K p s j⟩) ∧
    (∀ (tables : Tables) (ok : Nat → Bool),
      generate K p s out n false tables ok = ⟨false, 0, s, out⟩) ∧
    (∀ (tables : Tables) (ok : Nat → Bool) (j : Nat), j < s.cpu →
      completed s.memory tables ok j → ok j = false →
      generate K p s out n true tables ok = ⟨false, j, (history K p s j).ctx, out⟩) ∧
    (∀ (tables : Tables) (ok : Nat → Bool), completed s.memory tables ok s.cpu →
      let r := generate K p s out n true tables ok
      let finalState := (history K p s s.cpu).ctx
      r.success = true ∧ r.done = s.cpu ∧ r.ctx = finalState ∧
        r.output = expand K p finalState.key n ++ out.drop n ∧
        r.output.length = out.length ∧ (r.output.take n).length = n ∧
        r.output.drop n = out.drop n ∧
        ∀ blocks : Nat, n ≤ blocks * rate p →
          r.output.take n = (shakeBlocks K p finalState.key 0 blocks).take n) ∧
    (∀ key : Bytes, (expand K p key n).length = n) ∧
    (∀ (allocated : Bool) (a b : Tables) (ok : Nat → Bool),
      (allocated = true → ∀ i, i < s.cpu → ok i = true →
        populated s.memory (a i) ∧ populated s.memory (b i)) →
      generate K p s out n allocated a ok = generate K p s out n allocated b ok) ∧
    completed s.memory (fun _ => scatter s.memory) (fun _ => true) s.cpu ∧
    (∀ j, j < s.cpu → ∃ ok : Nat → Bool,
      completed s.memory (fun _ => scatter s.memory) ok j ∧ ok j = false) := by
  intro K p w s out n hs _ _ space
  have hm : 0 < s.memory := hs.2.2.2.2.2.1
  refine ⟨rfl, fun j _ => history_spec K p s hs j, ?_, shakeAt_zero K p, ?_, ?_,
    fun tables ok j _ => drive_spec K p s hs tables ok j, workspace_failure K p s out n,
    table_failure K p s hs out n, generation_success K p s hs out n space,
    fun key => expand_length K p key n, deterministic K p s hs out n,
    completed_witness _ _ hm, fun j _ => failure_witness _ j hm⟩
  · intro j _
    let f := history K p s j
    let blocks := fillBlock K p f.ctx.key
    let msg := hashPrefix f.ctx.memory f.ctx.key f.buf blocks (lineCount f.ctx.memory)
    let key := firstBytes K (rate p) (width p) (finish (rate p) 0x06 msg)
    have hk : key.length = width p :=
      output_length _ _ _ (sizes p).2.1 (Nat.le_of_lt (sizes p).2.2.1)
    exact ⟨rfl, (committed_key f.ctx p key (history_spec K p s hs j).1 hk).2.1⟩
  · intro key buf table hb ht t ht'
    obtain ⟨size, contents⟩ := line_persistence K p _ key buf hm hb t ht'
    exact ⟨run_lines_spec K p _ table key buf hm ht t ht', size, contents,
      hash_prefix_size K p _ key buf hm hb t ht'⟩
  · intro key buf i _
    rfl

end QRCS.SCB
