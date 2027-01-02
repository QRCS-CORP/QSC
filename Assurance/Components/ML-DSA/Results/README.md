# QSA-08A test and primary evidence index

The 29 jobs passed with 17,040 native cases. The public examples provided a separate reference for the applicable operations. The record identifies which message and parameter profiles were exercised. It makes no decision about an application’s trust in the signing key.

[Read the ML-DSA assessment](../../../../Assurance-Reports/Components/ML-DSA.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L843)

**ML-DSA | Publication revision 1.1 (QSA-PUB-02) | Scoped evidence integrated; final acceptance held**

[Component report](../README.md) · [Results register](results.json) · [Claims](claims.json) · [Applicability](applicability.json) · [Dependencies](dependency-map.json) · [Archive register](artifacts.json) · [Manifest](../SHA256SUMS)

## 1. Reading the evidence

This index describes all 32 stable test IDs and 1,000 recorded observations. The linked JSON is authoritative; this presentation does not change raw statuses or select new evidence. A test ID denotes a group, not a unique test vector. Synthetic test-harness controls qualify the measurement and verification procedures through expected detections, counterexamples and baseline outcomes. Production operations are evaluated separately.

For machine traversal: open [claims.json](claims.json), follow supporting_test_ids via test_index in [results.json](results.json), then the observation primary_evidence.archive and primary_evidence.member. Paths in JSON are relative to Assurance/. Match provenance.artifact_id to the archives array in [artifacts.json](artifacts.json); match the exact member path to members[].path and its SHA-256. The archive register also provides original workflow artifact URLs and digests. The execution records linked below provide commands, profile, source hashes and binary hashes when extracted.

## 2. Complete registered test matrix

The observed totals below are derived from the individual records. Functional groups recur across 20 profiles, two signing modes and two interface forms per parameter set. The raw status is retained in each JSON; the decision column explains its scoped meaning.

| Test ID | Purpose / method | Expected | Observed | Observations | Publication decision |
|---|---|---|---|---:|---|
| [QSA-MLDSA-44-ACVP-001](Tests/QSA-MLDSA-44-ACVP-001.json) | Seeded key generation; compare public/private key bytes to the reference fixtures. | Exact byte agreement | 80/80 groups; 2,000 / 2,000 case executions (25 per group) | 80 | PASS |
| [QSA-MLDSA-44-ACVP-002](Tests/QSA-MLDSA-44-ACVP-002.json) | Signature generation in deterministic and hedged configurations; compare output with the applicable signature fixtures. | Exact signature agreement | 80/80 groups; 1,200 / 1,200 case executions (15 per group) | 80 | PASS |
| [QSA-MLDSA-44-ACVP-003](Tests/QSA-MLDSA-44-ACVP-003.json) | Signature verification against public reference cases, including valid and invalid outcomes. | Match reference accept/reject decision | 80/80 groups; 1,200 / 1,200 case executions (15 per group) | 80 | PASS |
| [QSA-MLDSA-44-FUNC-001](Tests/QSA-MLDSA-44-FUNC-001.json) | Roundtrip signed-message recovery; context boundary and rejection checks; failure output length checks. | Recover original message; reject invalid cases | 80/80 groups; 1,280 / 1,280 case executions (16 per group) | 80 | PASS |
| [QSA-MLDSA-44-PERF-001](Tests/QSA-MLDSA-44-PERF-001.json) | Measure key generation, signing and verification over 128 repetitions each per backend. | All 384 operations complete | 768 operations / 2 groups | 2 | EXECUTION_SUCCESS |
| [QSA-MLDSA-65-ACVP-001](Tests/QSA-MLDSA-65-ACVP-001.json) | Seeded key generation; compare public/private key bytes to the reference fixtures. | Exact byte agreement | 80/80 groups; 2,000 / 2,000 case executions (25 per group) | 80 | PASS |
| [QSA-MLDSA-65-ACVP-002](Tests/QSA-MLDSA-65-ACVP-002.json) | Signature generation in deterministic and hedged configurations; compare output with the applicable signature fixtures. | Exact signature agreement | 80/80 groups; 1,200 / 1,200 case executions (15 per group) | 80 | PASS |
| [QSA-MLDSA-65-ACVP-003](Tests/QSA-MLDSA-65-ACVP-003.json) | Signature verification against public reference cases, including valid and invalid outcomes. | Match reference accept/reject decision | 80/80 groups; 1,200 / 1,200 case executions (15 per group) | 80 | PASS |
| [QSA-MLDSA-65-FUNC-001](Tests/QSA-MLDSA-65-FUNC-001.json) | Roundtrip signed-message recovery; context boundary and rejection checks; failure output length checks. | Recover original message; reject invalid cases | 80/80 groups; 1,280 / 1,280 case executions (16 per group) | 80 | PASS |
| [QSA-MLDSA-65-PERF-001](Tests/QSA-MLDSA-65-PERF-001.json) | Measure key generation, signing and verification over 128 repetitions each per backend. | All 384 operations complete | 768 operations / 2 groups | 2 | EXECUTION_SUCCESS |
| [QSA-MLDSA-87-ACVP-001](Tests/QSA-MLDSA-87-ACVP-001.json) | Seeded key generation; compare public/private key bytes to the reference fixtures. | Exact byte agreement | 80/80 groups; 2,000 / 2,000 case executions (25 per group) | 80 | PASS |
| [QSA-MLDSA-87-ACVP-002](Tests/QSA-MLDSA-87-ACVP-002.json) | Signature generation in deterministic and hedged configurations; compare output with the applicable signature fixtures. | Exact signature agreement | 80/80 groups; 1,200 / 1,200 case executions (15 per group) | 80 | PASS |
| [QSA-MLDSA-87-ACVP-003](Tests/QSA-MLDSA-87-ACVP-003.json) | Signature verification against public reference cases, including valid and invalid outcomes. | Match reference accept/reject decision | 80/80 groups; 1,200 / 1,200 case executions (15 per group) | 80 | PASS |
| [QSA-MLDSA-87-FUNC-001](Tests/QSA-MLDSA-87-FUNC-001.json) | Roundtrip signed-message recovery; context boundary and rejection checks; failure output length checks. | Recover original message; reject invalid cases | 80/80 groups; 1,280 / 1,280 case executions (16 per group) | 80 | PASS |
| [QSA-MLDSA-87-PERF-001](Tests/QSA-MLDSA-87-PERF-001.json) | Measure key generation, signing and verification over 128 repetitions each per backend. | All 384 operations complete | 768 operations / 2 groups | 2 | EXECUTION_SUCCESS |
| [QSA-MLDSA-BINARY-001](Tests/QSA-MLDSA-BINARY-001.json) | Retain release binary disassembly for subsequent semantic review. | Eight disassemblies per release profile | 10 profiles; 80 listed disassembly members | 10 | REVIEW_PENDING |
| [QSA-MLDSA-BINSEC-001](Tests/QSA-MLDSA-BINSEC-001.json) | Relational check of selected scalar eta codec under recorded model and bounds. | Secure classification within model | Tool: secure; exit 0 | 1 | SCOPED_VERIFIED |
| [QSA-MLDSA-BINSEC-CONTROL-001](Tests/QSA-MLDSA-BINSEC-CONTROL-001.json) | Synthetic positive relational control validates detection capability. | Insecure classification | Tool: insecure; exit 0 | 1 | CONTROL_QUALIFIED |
| [QSA-MLDSA-BINSEC-CONTROL-002](Tests/QSA-MLDSA-BINSEC-CONTROL-002.json) | Synthetic negative relational control validates baseline. | Secure classification | Tool: secure; exit 0 | 1 | CONTROL_QUALIFIED |
| [QSA-MLDSA-CBMC-001](Tests/QSA-MLDSA-CBMC-001.json) | Bounded eta coefficient roundtrip contract. | All model properties successful | 7,658/7,658 successful; 0 failed; 0 other; exit 0 | 1 | SCOPED_VERIFIED |
| [QSA-MLDSA-CBMC-002](Tests/QSA-MLDSA-CBMC-002.json) | Bounded t1 coefficient roundtrip contract. | All model properties successful | 7,658/7,658 successful; 0 failed; 0 other; exit 0 | 1 | SCOPED_VERIFIED |
| [QSA-MLDSA-CBMC-CONTROL-001](Tests/QSA-MLDSA-CBMC-CONTROL-001.json) | Synthetic positive bounded-check control validates counterexample detection. | Expected counterexample | 7,657/7,658 successful; 1 failed; 0 other; exit 10 | 1 | CONTROL_QUALIFIED |
| [QSA-MLDSA-CBMC-CONTROL-002](Tests/QSA-MLDSA-CBMC-CONTROL-002.json) | Synthetic negative bounded-check control validates successful proof outcome. | All model properties successful | 7,658/7,658 successful; 0 failed; 0 other; exit 0 | 1 | CONTROL_QUALIFIED |
| [QSA-MLDSA-COVERAGE-001](Tests/QSA-MLDSA-COVERAGE-001.json) | Record union of executable scalar source-line identities. | Coverage data retained; no threshold claimed | 48 source coverage members; 6 modules | 1 | RECORDED |
| [QSA-MLDSA-CT-001](Tests/QSA-MLDSA-CT-001.json) | Statistical timing screen for eta packing. | No difference detected under configured criteria | clang: abs(t)=2.110, n=1,049,769; gcc: abs(t)=2.103, n=1,049,769 | 2 | NO_DIFFERENCE_DETECTED |
| [QSA-MLDSA-CT-002](Tests/QSA-MLDSA-CT-002.json) | Statistical timing screen for eta roundtrip. | No difference detected under configured criteria | clang: abs(t)=2.040, n=1,049,769; gcc: abs(t)=1.372, n=1,049,769 | 2 | NO_DIFFERENCE_DETECTED |
| [QSA-MLDSA-CT-CONTROL-001](Tests/QSA-MLDSA-CT-CONTROL-001.json) | Synthetic positive timing control checks detection sensitivity. | Difference detected | clang: abs(t)=86.982, n=49,989; gcc: abs(t)=464.358, n=49,989 | 2 | CONTROL_QUALIFIED |
| [QSA-MLDSA-CT-CONTROL-002](Tests/QSA-MLDSA-CT-CONTROL-002.json) | Synthetic negative timing control checks baseline. | No difference detected | clang: abs(t)=1.890, n=1,049,769; gcc: abs(t)=2.276, n=1,049,769 | 2 | CONTROL_QUALIFIED |
| [QSA-MLDSA-FUZZ-001](Tests/QSA-MLDSA-FUZZ-001.json) | Public-fixture fuzz harness, scalar and AVX2. | Complete scheduled invocations without reported failure | 20,000 invocations / 2 observations | 2 | PASS |
| [QSA-MLDSA-PREFLIGHT-001](Tests/QSA-MLDSA-PREFLIGHT-001.json) | Validate preparation and campaign provenance before native jobs. | Preflight succeeds | 1/1 preflight observation passed | 1 | PASS |
| [QSA-MLDSA-REF-001](Tests/QSA-MLDSA-REF-001.json) | Independent dilithium-py checks with scalar and AVX2, deterministic and hedged. | Reference correspondence and functional checks pass | 852 case executions / 4 observations | 4 | PASS |
| [QSA-MLDSA-STATIC-001](Tests/QSA-MLDSA-STATIC-001.json) | GCC scalar compiler analysis across eight build variants. | Analysis completes; diagnostics recorded | 8 build logs; 0 warnings | 1 | EXECUTION_SUCCESS |

## 3. Claim-to-evidence navigation

The claim register uses scoped execution review, not final design acceptance. The following links resolve to the exact registered tests; the narrower target-specific boundaries in the component report govern interpretation.

| Claim ID | Test records |
|---|---|
| QSA-08A-BINARY | [QSA-MLDSA-BINARY-001](Tests/QSA-MLDSA-BINARY-001.json) |
| QSA-08A-BINSEC | [QSA-MLDSA-BINSEC-001](Tests/QSA-MLDSA-BINSEC-001.json), [QSA-MLDSA-BINSEC-CONTROL-001](Tests/QSA-MLDSA-BINSEC-CONTROL-001.json), [QSA-MLDSA-BINSEC-CONTROL-002](Tests/QSA-MLDSA-BINSEC-CONTROL-002.json) |
| QSA-08A-CBMC | [QSA-MLDSA-CBMC-001](Tests/QSA-MLDSA-CBMC-001.json), [QSA-MLDSA-CBMC-002](Tests/QSA-MLDSA-CBMC-002.json), [QSA-MLDSA-CBMC-CONTROL-001](Tests/QSA-MLDSA-CBMC-CONTROL-001.json), [QSA-MLDSA-CBMC-CONTROL-002](Tests/QSA-MLDSA-CBMC-CONTROL-002.json) |
| QSA-08A-COVERAGE | [QSA-MLDSA-COVERAGE-001](Tests/QSA-MLDSA-COVERAGE-001.json) |
| QSA-08A-FUNCTIONAL | [QSA-MLDSA-44-ACVP-001](Tests/QSA-MLDSA-44-ACVP-001.json), [QSA-MLDSA-44-ACVP-002](Tests/QSA-MLDSA-44-ACVP-002.json), [QSA-MLDSA-44-ACVP-003](Tests/QSA-MLDSA-44-ACVP-003.json), [QSA-MLDSA-44-FUNC-001](Tests/QSA-MLDSA-44-FUNC-001.json), [QSA-MLDSA-65-ACVP-001](Tests/QSA-MLDSA-65-ACVP-001.json), [QSA-MLDSA-65-ACVP-002](Tests/QSA-MLDSA-65-ACVP-002.json), [QSA-MLDSA-65-ACVP-003](Tests/QSA-MLDSA-65-ACVP-003.json), [QSA-MLDSA-65-FUNC-001](Tests/QSA-MLDSA-65-FUNC-001.json), [QSA-MLDSA-87-ACVP-001](Tests/QSA-MLDSA-87-ACVP-001.json), [QSA-MLDSA-87-ACVP-002](Tests/QSA-MLDSA-87-ACVP-002.json), [QSA-MLDSA-87-ACVP-003](Tests/QSA-MLDSA-87-ACVP-003.json), [QSA-MLDSA-87-FUNC-001](Tests/QSA-MLDSA-87-FUNC-001.json) |
| QSA-08A-FUZZ | [QSA-MLDSA-FUZZ-001](Tests/QSA-MLDSA-FUZZ-001.json) |
| QSA-08A-INDEPENDENT-REFERENCE | [QSA-MLDSA-REF-001](Tests/QSA-MLDSA-REF-001.json) |
| QSA-08A-PERFORMANCE | [QSA-MLDSA-44-PERF-001](Tests/QSA-MLDSA-44-PERF-001.json), [QSA-MLDSA-65-PERF-001](Tests/QSA-MLDSA-65-PERF-001.json), [QSA-MLDSA-87-PERF-001](Tests/QSA-MLDSA-87-PERF-001.json) |
| QSA-08A-PROVENANCE | [QSA-MLDSA-PREFLIGHT-001](Tests/QSA-MLDSA-PREFLIGHT-001.json) |
| QSA-08A-STATIC | [QSA-MLDSA-STATIC-001](Tests/QSA-MLDSA-STATIC-001.json) |
| QSA-08A-TIMING | [QSA-MLDSA-CT-001](Tests/QSA-MLDSA-CT-001.json), [QSA-MLDSA-CT-002](Tests/QSA-MLDSA-CT-002.json), [QSA-MLDSA-CT-CONTROL-001](Tests/QSA-MLDSA-CT-CONTROL-001.json), [QSA-MLDSA-CT-CONTROL-002](Tests/QSA-MLDSA-CT-CONTROL-002.json) |

## 4. Retained primary archives

All 29 archives are marked current in the archive register. The members and internal-manifest counts are recorded integrity totals, not a new byte-level re-verification. The workflow analysis run has accepted attempt 2; artifacts from attempt 1 can still be selected current. The preflight archive has no internal manifest entries recorded.

| Artifact / retained ZIP | Extracted execution JSON (where present) | Members | Internal entries | Workflow |
|---|---|---:|---:|---|
| [17042514854](Archives/github-actions-artifact-17042514854.zip) — qsa08a-gcc-avx2-release-49895574483-1 | [Execution record](Executions/17042514854/results.json) | 65 | 64 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17042744470](Archives/github-actions-artifact-17042744470.zip) — qsa08a-msvc-avx2-release-49895574483-1 | [Execution record](Executions/17042744470/results.json) | 83 | 82 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17043749913](Archives/github-actions-artifact-17043749913.zip) — qsa08a-clang-avx2-release-49895574483-1 | [Execution record](Executions/17043749913/results.json) | 65 | 64 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17043759955](Archives/github-actions-artifact-17043759955.zip) — qsa08a-gcc-avx512-release-49895574483-1 | [Execution record](Executions/17043759955/results.json) | 65 | 64 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17044208585](Archives/github-actions-artifact-17044208585.zip) — qsa08a-gcc-scalar-coverage-49895574483-1 | [Execution record](Executions/17044208585/results.json) | 275 | 274 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17044673629](Archives/github-actions-artifact-17044673629.zip) — qsa08a-msvc-avx2-sanitizer-49895574483-1 | [Execution record](Executions/17044673629/results.json) | 76 | 75 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045047307](Archives/github-actions-artifact-17045047307.zip) — qsa08a-preflight-49895574483-1 | Archive member only | 19 | 0 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045105930](Archives/github-actions-artifact-17045105930.zip) — qsa08a-msvc-scalar-release-49895574483-1 | [Execution record](Executions/17045105930/results.json) | 83 | 82 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045156239](Archives/github-actions-artifact-17045156239.zip) — qsa08a-gcc-arm-release-49895574483-1 | [Execution record](Executions/17045156239/results.json) | 65 | 64 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045187176](Archives/github-actions-artifact-17045187176.zip) — qsa08a-apple-clang-arm-sanitizer-49895574483-1 | [Execution record](Executions/17045187176/results.json) | 81 | 80 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045202280](Archives/github-actions-artifact-17045202280.zip) — qsa08a-clang-avx2-sanitizer-49895574483-1 | [Execution record](Executions/17045202280/results.json) | 57 | 56 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045412730](Archives/github-actions-artifact-17045412730.zip) — qsa08a-gcc-scalar-static-49895574483-1 | [Execution record](Executions/17045412730/results.json) | 57 | 56 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045461535](Archives/github-actions-artifact-17045461535.zip) — qsa08a-gcc-scalar-release-49895574483-1 | [Execution record](Executions/17045461535/results.json) | 65 | 64 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045492186](Archives/github-actions-artifact-17045492186.zip) — qsa08a-msvc-scalar-sanitizer-49895574483-1 | [Execution record](Executions/17045492186/results.json) | 76 | 75 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045600818](Archives/github-actions-artifact-17045600818.zip) — qsa08a-gcc-scalar-sanitizer-49895574483-1 | [Execution record](Executions/17045600818/results.json) | 57 | 56 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045646761](Archives/github-actions-artifact-17045646761.zip) — qsa08a-clang-scalar-release-49895574483-1 | [Execution record](Executions/17045646761/results.json) | 65 | 64 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045890534](Archives/github-actions-artifact-17045890534.zip) — qsa08a-apple-clang-arm-release-49895574483-1 | [Execution record](Executions/17045890534/results.json) | 89 | 88 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17046195374](Archives/github-actions-artifact-17046195374.zip) — qsa08a-clang-scalar-sanitizer-49895574483-1 | [Execution record](Executions/17046195374/results.json) | 57 | 56 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17046350212](Archives/github-actions-artifact-17046350212.zip) — qsa08a-clang-avx512-release-49895574483-1 | [Execution record](Executions/17046350212/results.json) | 65 | 64 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17046380259](Archives/github-actions-artifact-17046380259.zip) — qsa08a-gcc-avx2-sanitizer-49895574483-1 | [Execution record](Executions/17046380259/results.json) | 57 | 56 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17046530084](Archives/github-actions-artifact-17046530084.zip) — qsa08a-gcc-arm-sanitizer-49895574483-1 | [Execution record](Executions/17046530084/results.json) | 57 | 56 | [Run 49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| [17045615546](Archives/github-actions-artifact-17045615546.zip) — qsa08a-reference-avx2-49895574453-1 | Archive member only | 32 | 31 | [Run 49895574453](https://github.com/QRCS-CORP/QSC/actions/runs/49895574453) |
| [17046120043](Archives/github-actions-artifact-17046120043.zip) — qsa08a-reference-scalar-49895574453-1 | Archive member only | 32 | 31 | [Run 49895574453](https://github.com/QRCS-CORP/QSC/actions/runs/49895574453) |
| [17044617575](Archives/github-actions-artifact-17044617575.zip) — qsa08a-timing-clang-49895574647-1 | [Execution record](Executions/17044617575/results.json) | 15 | 14 | [Run 49895574647](https://github.com/QRCS-CORP/QSC/actions/runs/49895574647) |
| [17044647586](Archives/github-actions-artifact-17044647586.zip) — qsa08a-timing-gcc-49895574647-2 | [Execution record](Executions/17044647586/results.json) | 15 | 14 | [Run 49895574647](https://github.com/QRCS-CORP/QSC/actions/runs/49895574647) |
| [17044678198](Archives/github-actions-artifact-17044678198.zip) — qsa08a-public-fixtures-avx2-49895574647-1 | Archive member only | 287 | 286 | [Run 49895574647](https://github.com/QRCS-CORP/QSC/actions/runs/49895574647) |
| [17044885881](Archives/github-actions-artifact-17044885881.zip) — qsa08a-cbmc-49895574647-1 | [Execution record](Executions/17044885881/qsa08a-formal/results.json) | 23 | 20 | [Run 49895574647](https://github.com/QRCS-CORP/QSC/actions/runs/49895574647) |
| [17045486489](Archives/github-actions-artifact-17045486489.zip) — qsa08a-public-fixtures-scalar-49895574647-1 | Archive member only | 253 | 252 | [Run 49895574647](https://github.com/QRCS-CORP/QSC/actions/runs/49895574647) |
| [17045638189](Archives/github-actions-artifact-17045638189.zip) — qsa08a-binsec-QSA-MLDSA-BINSEC-001-49895574647-1 | [Execution record](Executions/17045638189/qsa-binsec/results.json) | 43 | 40 | [Run 49895574647](https://github.com/QRCS-CORP/QSC/actions/runs/49895574647) |

## 5. Worked evidence navigation

For each example, the test JSON identifies the observation, profile, source/assurance revision, primary member and artifact. Verify the member digest against the archive register before interpreting the original output. ZIP members are identified by path, not by fabricated GitHub links.

| Test record | Example archive | Exact primary member | Member SHA-256 |
|---|---|---|---|
| [QSA-MLDSA-44-ACVP-001](Tests/QSA-MLDSA-44-ACVP-001.json) | [17042514854](Archives/github-actions-artifact-17042514854.zip) | `deterministic-qualified-run.log` | `f4dc56c057e14d7db43b3c359dbaecb8cb43c583a6f4366056db79cb67318b9e` |
| [QSA-MLDSA-CT-001](Tests/QSA-MLDSA-CT-001.json) | [17044617575](Archives/github-actions-artifact-17044617575.zip) | `results.json` | `d3b78b690197a7ec342fc54ea25cdb3cb4d59ad1b49950f7f8b29690f7e7b2ab` |
| [QSA-MLDSA-CBMC-001](Tests/QSA-MLDSA-CBMC-001.json) | [17044885881](Archives/github-actions-artifact-17044885881.zip) | `qsa08a-formal/results.json` | `f00ff6047572a04c20936cf29fc48855b11d3d542de41f31549a808d5816f772` |
| [QSA-MLDSA-BINSEC-001](Tests/QSA-MLDSA-BINSEC-001.json) | [17045638189](Archives/github-actions-artifact-17045638189.zip) | `qsa-binsec/results.json` | `657f9a56f914bffe217fd197799dc12e86f5a96a1b759534393de7b5e1dd5138` |

## 6. Exceptions and scope

The accepted index contains no unexpected failed functional group. The synthetic CBMC positive control qualified counterexample detection; release binary semantic review remains pending. Prehash and internal-mu interfaces are outside the native API scope; full interprocedural semantic review, dependency acceptance and full-service leakage acceptance remain held. The [applicability register](applicability.json) and [component assessment](../README.md#final-technical-security-assessment) define the boundaries. No raw tests or results were changed by this publication revision.
