# QSA-LEAN-00 · Hosted qualification

**Qualified on 30 December 2026.** All seven controls met their expected outcomes in a single Ubuntu 24.04 x86-64 job. This acceptance covers Lean 4.37.0, bundled Lake, the pinned Mathlib and VCVio imports and the axiom policy in the [standard](../QRCS_Lean_4_Cryptographic_Assurance_Standard_v1.0.md). It grants no construction proof credit.

[Measured commit](https://github.com/QRCS-CORP/QSC/commit/61d2c6bf596236798caf97e86d37b768b607df67) · [Run 52838402273](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) · [Job 163565500508](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273/job/163565500508) · [Reviewed results](qualification-review.json) · [Retained ZIP](QSA-LEAN-00_18275863915.zip)

## Observations

| ID | What the job demonstrated | Disposition |
|---|---|---|
| L00-01 | Lean checked the arithmetic statement. | Accepted |
| L00-02 | Lean resolved and checked the Mathlib primality statement. | Accepted |
| L00-03 | Lean checked the VCVio finite-sampler support statement. | Accepted |
| L00-04 | The incorrect equality at Invalid.lean line 3 failed with the intended reflexivity diagnostic and exit code 1. | Expected rejection |
| L00-05 | The outer theorem depended on sorryAx through an incomplete helper. | Expected rejection |
| L00-06 | The outer theorem depended on the explicitly introduced qsaForeign axiom. | Expected rejection |
| L00-07 | No report existed for qsaMissing. The auditor rejected a count of zero. | Expected rejection |

The three positive declarations used only propext, Classical.choice and Quot.sound. The only proof error and placeholder warning in the fixture logs came from the intentionally invalid and incomplete controls. The fixture formatting option was corrected to format.width before the first dispatch. No control threshold or target changed.

## Integrity and reuse

The job ran from 20:56:50 to 20:58:35 UTC on attempt 1. The reviewer matched the branch, job, measured commit, compiler digest check, VCVio revision and all 12 resolved package revisions to [qualification.json](../qualification.json). The workflow verified its checked-in input hashes. The original [Actions artifact](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273/artifacts/18275863915) contains 17 files and occupies 12,952 bytes. Its SHA-256 is

`121981c5a77011022942d37ffcc1c8f964ca685be538fb0105043aeeb35f3022`

The downloaded archive matched the service digest, [handoff file list](../handoff.json) and all 16 internal member hashes. The seven embedded input files matched the measured sources. Verify the three retained files with `sha256sum -c SHA256SUMS` here, then verify the archive's own SHA256SUMS in a clean extraction directory. Preserve these results when reusing this configuration. Assess changed tools and additional modules only where needed.

## Four separate analyses

| Construction | Local supporting lemmas | Frozen objectives still open |
|---|---:|---:|
| [QMAC](../../../../Components/QMAC/Design/Lean4/README.md) | 15 | 5 |
| [SCB](../../../../Components/SCB/Design/Lean4/README.md) | 9 | 5 |
| [RCS](../../../../Components/RCS/Design/Lean4/README.md) | 14 | 6 |
| [CSX](../../../../Components/CSX/Design/Lean4/README.md) | 9 | 6 |

The four modules passed local Lean preflight. Those results are separate from the public toolchain job. QSA-LEAN-01 starts with QMAC-01, the finite-field representation and multiplication model. The [22-objective register](../objectives.json) remains unchanged. No production files, existing tests or private repositories were modified.
