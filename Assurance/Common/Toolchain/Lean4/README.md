# QSA-LEAN-00 · Shared Lean 4 assurance

This package fixes the proof scope and provides the public QSC qualification job. The workflow only checks the shared proof environment. It runs no native QSC tests and contains no claims of completed component proofs.

## Review the scope

- Read the [QRCS Lean 4 Cryptographic Assurance Standard](QRCS_Lean_4_Cryptographic_Assurance_Standard_v1.0.md) for the acceptance rules, preconditions and complete register.
- Use [inventory.json](inventory.json) to trace the 15 source identities, 34 selected evidence digests, 11 publications, earlier run IDs and limits of reuse.
- Use [objectives.json](objectives.json) for 22 frozen declaration names, contracts, prerequisite IDs and profile mappings. The initial state remains immutable. Record later results in the corresponding component design evidence.
- Use [qualification.json](qualification.json) for the compiler, VCVio and dependency revisions, trusted logical axioms and seven control outcomes. The [handoff manifest](handoff.json) lists the scope, input digests and expected members of a successful archive.

## Run and review

The [workflow](../../../../.github/workflows/assurance-qsa-lean-00.yml) listens only for a push that changes its own path on the public QSC branch `assurance/qsa-lean-00`. Begin with the pinned QSC commit and add this package in one commit. Preserve the exact contents of the tree. A documentation change alone does not start a second job. Do not push a second copy if a run is already present for the intended commit.

1. From the QSC root run `sha256sum -c Assurance/Common/Toolchain/Lean4/SHA256SUMS` on a checkout with LF line endings. Verify that only the listed package and its checksum file were added to the source baseline.
2. In [QSC Actions](https://github.com/QRCS-CORP/QSC/actions), identify the job by branch, commit and workflow name. The job uses read-only repository permissions and a 60-minute limit. It verifies the compiler download and the package lock, obtains matching Mathlib build artifacts and builds the two selected import trees from the pinned workspace.
3. Review the actual Lean messages. Positive.lean must produce three eligible axiom lists. Invalid.lean must fail on the false equality. Incomplete.lean and Foreign.lean must elaborate and then fail the axiom policy for their specific transitive dependencies. The seventh control checks that a missing declaration is rejected. Keep the three negative fixtures out of all construction libraries.
4. Verify the downloaded ZIP digest against Actions metadata. Check its member list against handoff.json and run `sha256sum -c SHA256SUMS` inside the extracted artifact. Compare environment.json to qualification.json, and compare the job and run identifiers to the measured head. Match results.json, each fixture log and the build log to the seven expected observations. Retain the archive before GitHub expiry.
5. Record the measured commit, run, attempt, job, artifact identifiers, digest and review disposition separately. A missing result leaves the capability unqualified. Keep failed attempts for diagnosis and correct only the affected assurance scope.

The entry point for subsequent work is QSA-LEAN-01, QMAC. Inherit the shared environment only after its evidence is accepted. Keep existing public implementation campaigns and all private repositories outside this job.
