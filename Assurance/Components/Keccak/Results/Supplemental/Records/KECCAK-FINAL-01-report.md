# KECCAK-FINAL-01 — Historical evidence recovery and integrity reconciliation

**Disposition: COMPLETE — stage exit criterion met.** All 207 registered historical delivery paths have an exact-byte recovery and a recorded next action. No rerun or replacement execution is required solely to resolve the historical retention gap.

## 1. Scope and baseline

- Repository: [QRCS-CORP/QSC](https://github.com/QRCS-CORP/QSC).
- Audited master: [14d2dc39f796b82a447325c2654658ba543cba12](https://github.com/QRCS-CORP/QSC/commit/14d2dc39f796b82a447325c2654658ba543cba12).
- Historical production source: [9f152147ba5cec62b443753dad9df3e1886da880](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880).
- QSA-01E assurance revision: [08ba10e8c00f0ce320487d3dbc7f37e3c3f2ac1b](https://github.com/QRCS-CORP/QSC/commit/08ba10e8c00f0ce320487d3dbc7f37e3c3f2ac1b); GCC 14.2.0, Linux x86-64 scalar, historical scope.
- Governing recovery list: [legacy-primary-delivery.SHA256SUMS](https://github.com/QRCS-CORP/QSC/blob/14d2dc39f796b82a447325c2654658ba543cba12/Assurance/legacy-primary-delivery.SHA256SUMS).
- Reviewed: master catalogue; the four component report, Results and Analysis pages; structured claim, applicability, artifact, coverage and results registers; dependency map; integrity review; original archive index, claims, summary and reproduction configuration snapshots. All 165 registered individual test JSON records were fetched and indexed (231 execution records); this stage reconciles provenance, not the semantic correctness of every test.

## 2. Verification method and results

The original hosted [QSA-01E consolidated run](https://github.com/QRCS-CORP/QSC/actions/runs/48411110312) supplied artifact 16337909603. Its ZIP was downloaded directly, checked for ZIP integrity, hashed and compared with GitHub’s published SHA-256 digest. The original embedded tarball was independently hashed against the enclosed SHA-256 file and the previously documented digest. The tar was read without executing any archived file. All archive members were independently hashed, original and legacy manifests compared, retained Git blob identities and sizes reconciled, and all embedded original ZIPs checked against their registered digests, CRCs, and internal manifests.

| Integrity measurement | Result |
|---|---:|
| Hosted consolidated ZIP SHA-256 and CRC | Match / PASS |
| Embedded original tar SHA-256 | Match |
| Original tar file members | 1,485 |
| Original QSA-01E manifest entries verified | 1,460/1,460 |
| Historical missing paths recovered and SHA-256 matched | 207/207 |
| Current primary archive members matched by Git blob ID and size | 1,278/1,278 |
| Those current members matched to master SHA-256 manifest | 1,278/1,278 |
| Additional missing original tar members | 0 |
| Original campaign ZIP archive digest and size matches | 19/19 |
| Published GitHub API campaign digests matched | 17/17 available |
| Campaign ZIP CRC checks | 19/19 |
| Original campaign non-directory ZIP members hashed and compared with tar extraction | 935/935 |
| Embedded ZIP internal manifest checks | 888/888 entries |
| Historical paths requiring replacement execution due to retention | 0 |

The original QSA-01E manifest excludes 25 checksum-manifest files (the enclosing manifest and 24 internal manifests). These are not missing evidence: their bytes are preserved in the verified outer archive, and each was included in the retained Git blob and master checksum comparisons. The archived archive-index.json is byte-identical to the repository version. The master SHA-256 reconciliation is limited to the 1,278 available files within the original QSA-01E member layout; it is not a full repository-wide manifest validation.

**Original hosted ZIP SHA-256:** 44db8a598b8736b56b829418ec59d47c63723d8c5b675cb256c6a5051fe2e29c

**Original tar SHA-256:** 719dffdfd9774daada2c5174db1e6c3a2989f782630e4ce9b9a204f564773350

## 3. Historical path disposition

| Component | Historical paths | Recovered original ZIPs | Verified extracted members | Unresolved |
|---|---:|---:|---:|---:|
| SHA3 | 71 | 5 | 66 | 0 |
| SHAKE | 44 | 5 | 39 | 0 |
| CSHAKE | 47 | 4 | 43 | 0 |
| KMAC | 45 | 5 | 40 | 0 |
| **Total** | **207** | **19** | **188** | **0** |

Every recovered extracted member also matched its corresponding member inside the original campaign ZIP. Per-path identities, expected and actual SHA-256, exact archive member, source and assurance commits, workflow, attempt, artifact ID, direct and campaign-associated test IDs, prior repository path status and next action are recorded in the machine-readable [recovery register](KECCAK-FINAL-01-recovery-register.json). Direct test associations are separately identified; shared binaries, objects, coverage data and complete archives may apply to several tests rather than one. No historical record was overwritten, synthesized or relabelled as a new execution.

### Hosted-artifact exceptions

| Component | Artifact ID | Historical run | Direct lookup | Disposition |
|---|---:|---:|---|---|
| SHAKE CBMC | 16242169735 | [48217034889](https://github.com/QRCS-CORP/QSC/actions/runs/48217034889) | HTTP 404 | Original ZIP recovered from QSA-01E; digest and size match registered values |
| cSHAKE CBMC | 16255189205 | [48245814801](https://github.com/QRCS-CORP/QSC/actions/runs/48245814801) | HTTP 404 | Original ZIP recovered from QSA-01E; digest and size match registered values |

The other 17 campaign artifacts have individually matched hosted metadata. The two exceptions are unresolvable through direct hosted lookup, not missing primary archive bytes. The original consolidated artifact establishes the recovery chain. No current hosted digest is invented for these records.

## 4. Historical execution metrics (not new tests)

The original archive index and acceptance summary independently record 34,558 functional case/record executions, 59 named groups per build across the four component campaigns, 25 timing target IDs, 25 CBMC target IDs and 23 BINSEC target IDs. These are distinct historical units. This stage makes no new correctness, constant-time, formal proof, full machine-code semantic or current-release applicability claim.

## 5. Recovery delivery and next action

Each component recovery ZIP contains only its historical missing paths rooted at Assurance/, with original bytes unchanged. Its ZIP integrity and each member SHA-256 were independently verified. The recovery ZIPs are newly created delivery containers; they are not the original GitHub artifact ZIPs. The 19 original ZIPs inside them retain their original registered digests.

| File | Recovered paths | SHA-256 |
|---|---:|---|
| KECCAK-FINAL-01-SHA3-recovered-files.zip | 71 | 1a6ce853d9c830e3df595338970fc6106c81fe8732f4ee78358c39eb8cf9f076 |
| KECCAK-FINAL-01-SHAKE-recovered-files.zip | 44 | 20b8db48fb96350e1fad2fa2a0ff18bb2c13e425791b3cfdbe29be82f5d32403 |
| KECCAK-FINAL-01-CSHAKE-recovered-files.zip | 47 | 3f0f92d83ec0b8cd7f47a6ec9cf03bb4fd7c3126c09e8aee4ce367083ca40264 |
| KECCAK-FINAL-01-KMAC-recovered-files.zip | 45 | 15076f66376ca57ed0348e0885a8f581130b8e580f4c783ffa4523d8754ee37d |

Retain the four recovery packages in controlled storage. The original consolidated hosted ZIP is also available from [artifact 16337909603](https://github.com/QRCS-CORP/QSC/actions/runs/48411110312/artifacts/16337909603) while it remains available. If repository retention is later authorized, extract to the repository root without changing original bytes, resolve any file size/ignore-policy constraints and reconcile the legacy and current manifests in the publication stage. No production or repository content was modified in KECCAK-FINAL-01. Do not blindly commit binary files or delete legacy expected hashes.

**Next: KECCAK-FINAL-02 — source, configuration and backend coverage audit.** The historic retention deficit is resolved in recovered evidence. Establish current release transitive applicability, supported API/backend coverage and targeted supplemental scope before new runs. Full compiled-code semantic and formal acceptance remain distinct later obligations.

### Standards applied

The supplied continuation roadmap and the repository’s [Component Report Standard](https://github.com/QRCS-CORP/QSC/blob/14d2dc39f796b82a447325c2654658ba543cba12/Assurance/Common/Component-Report-Standard.md) and [Assurance Publication Records schema](https://github.com/QRCS-CORP/QSC/blob/14d2dc39f796b82a447325c2654658ba543cba12/Assurance/Common/Schemas/assurance-publication-1.0.md) govern this stage record. Separate authoritative corporate and assurance standards named in the roadmap were not located in the inspected repository or title search; exact conformity to those unrecovered documents is not asserted. No C/C++ changes were made.
