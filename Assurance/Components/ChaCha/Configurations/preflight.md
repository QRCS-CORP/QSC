# QSA-16 preflight and preparation record

This record establishes preparation status. The later combined campaign passed 29 intended jobs.

[Implementation results](../../../../Assurance-Reports/Components/ChaCha.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/ChaCha/Configurations/preflight.md)

**Status:** Partial preparation; not launched or accepted. Internal engineering work product, not a public assurance result.

**Observed source:** [`8d2ed568276a8009cf4bea8181640ee149c71a46`](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46), current `master` as retrieved on 13 December 2026. The roadmap inventory baseline is `6b9f223b84b0614557d4051892786a0fcdbaa914`. Obtain central baseline approval and reconcile the delta before execution. The proposed branch `assurance/qsa-16-chacha-poly1305` did not exist when checked; no branch was created.

## 1. Scope

Own ChaCha and Poly1305 component directories only. Treat ChaCha stream processing, standalone Poly1305, and authenticated ChaCha-Poly1305 records as separate subjects. The 32-byte ChaCha key with 12-byte nonce is the RFC 8439 profile. The 16-byte key with 12-byte nonce is a QSC legacy profile, not an RFC 8439 interoperability claim. Poly1305 uses a 32-byte one-time key and produces a 16-byte tag. The AEAD API uses a fresh initialized state for each record. AAD is supplied once, not as an arbitrary incremental stream. Nonce uniqueness is a caller obligation; do not claim internal automatic nonce advancement. Standard AEAD payload begins at block counter 1 after deriving the one-time key at counter 0.

The 32-bit block counter gives a mathematical maximum of 2^32 blocks (256 GiB) for the raw stream starting at zero and (2^32 - 1) blocks (256 GiB minus 64 bytes) for the RFC AEAD payload. These are construction limits, not measured allocation capacities or accepted QSC behavior. Verify checked state handling and API/platform size restrictions before accepting corresponding implementation claims.

## 2. Inspected inventory

| Path | Git blob SHA |
|---|---|
| [Source/QSC/chacha.c](https://github.com/QRCS-CORP/QSC/blob/8d2ed568276a8009cf4bea8181640ee149c71a46/Source/QSC/chacha.c) | `34b7236cdf44aeb30cb82a111a602443999b5d30` |
| [Source/QSC/chacha.h](https://github.com/QRCS-CORP/QSC/blob/8d2ed568276a8009cf4bea8181640ee149c71a46/Source/QSC/chacha.h) | `9140ce14f0f7ee58247e3cb43ccb7eab656fd724` |
| [Source/QSC/poly1305.c](https://github.com/QRCS-CORP/QSC/blob/8d2ed568276a8009cf4bea8181640ee149c71a46/Source/QSC/poly1305.c) | `2d3f190649182fad3396ef642e9f9219767d26d9` |
| [Source/QSC/poly1305.h](https://github.com/QRCS-CORP/QSC/blob/8d2ed568276a8009cf4bea8181640ee149c71a46/Source/QSC/poly1305.h) | `c48b762b42ea4d8c66b800ed7c3ee9b8b04a3653` |
| [Source/QSCTest/chacha_test.c](https://github.com/QRCS-CORP/QSC/blob/8d2ed568276a8009cf4bea8181640ee149c71a46/Source/QSCTest/chacha_test.c) | `c8a2e6cbd3ed4fd1016761715feade59214b3fbc` |
| [Source/QSCTest/poly1305_test.c](https://github.com/QRCS-CORP/QSC/blob/8d2ed568276a8009cf4bea8181640ee149c71a46/Source/QSCTest/poly1305_test.c) | `490fec8d224a9efc51efef79093241e1a358d46e` |
| [Source/QSC/intutils.h](https://github.com/QRCS-CORP/QSC/blob/8d2ed568276a8009cf4bea8181640ee149c71a46/Source/QSC/intutils.h) | `2625ccb78b16f9b578e0b46e8fbaba92cf109591` |
| [Source/QSC/memutils.h](https://github.com/QRCS-CORP/QSC/blob/8d2ed568276a8009cf4bea8181640ee149c71a46/Source/QSC/memutils.h) | `52bc4232f1b62c9065c33fc8f9ebaa085917ed09` |
| [Source/QSC/qsccommon.h](https://github.com/QRCS-CORP/QSC/blob/8d2ed568276a8009cf4bea8181640ee149c71a46/Source/QSC/qsccommon.h) | `1c44b7a18d42305be92c91e1afc4b27bdb2efa4a` |

The existing QSC test sources contain ChaCha-128/256 known-answer tests, a ChaCha-Poly1305 known-answer test, wide equality tests, and Poly1305 known-answer and block-update tests. Their presence is source inventory, not execution evidence. Keep them unchanged.

### Distinct implementation regions

| Subject | Observed source paths and regions | Qualification distinction |
|---|---|---|
| ChaCha | `chacha_permute_p512c`, `chacha_permute_p4x512h`, `chacha_permute_p8x512h`, `chacha_permute_p16x512h`, `chacha_permute_p4x512_arm` | Scalar; AVX; AVX2; AVX-512; ARM intrinsics. Wide processing can be followed by narrower and scalar tails. |
| ChaCha state | `chacha_has_capacity`, `qsc_chacha_transform_checked`, `qsc_chacha_transform` | Cached partial-block processing, checked failure contract, legacy output clearing. |
| Poly1305 | `poly1305_block`, `poly1305_blocks_register`, `poly1305_blocks4_avx2`, `poly1305_blocks8_avx512` | Scalar and vector paths; AVX2 threshold 1024 bytes; AVX-512 threshold 8192 bytes and explicit AVX512DQ compiler guard. |
| Poly1305 lifecycle | `qsc_poly1305_initialize`, `update`, `blockupdate`, `finalize`, `verify`, `reset`, `dispose` (public names have `qsc_poly1305_` prefix) | Key clamping, message buffering, reduction, tag generation, comparison and disposal. |
| AEAD | `qsc_chacha_poly1305_initialize`, `set_associated`, `encrypt_checked`, `encrypt`, `decrypt`, `dispose`; `chacha_poly1305_finalize` | Derivation, AAD/ciphertext padding, length framing, verification before plaintext output, state lifecycle. |

The actual preprocessor configuration and disassembly must establish which backend executes. Do not infer an AVX-512 Poly1305 implementation merely from an AVX-512 runner label. Verify the scalar Poly1305 implementation on ARM. Platform and tool versions in the planning matrix are not pinned or claimed executed.

## 3. Independent reference preparation

[Reference oracle](../References/reference.py) models the ChaCha ARX block, integer-modulus Poly1305 and RFC record framing. It contains four fixed RFC known answers and a deterministic public fixture generator; the proposed generator emits 42 stream, 18 standalone MAC and 252 AEAD records, separately identifying the standard and legacy key lengths. These are intended counts, not executed vectors. The Python oracle deliberately uses straightforward arithmetic rather than QSC's limb representation or SIMD implementation; it is not a production implementation or side-channel model. Confirm the RFC oracle checks and cross-check the standard profile against a pinned independent library on the hosted runner before relying on generated records. Add separately sourced RFC Appendix A and pinned Wycheproof cases where applicable; reconcile their provenance and license.

Proposed hosted CI working directory: repository root. Proposed reference preparation command (not executed):

```sh
python Assurance/Components/ChaCha/References/reference.py --emit qsa16-fixtures.json
```

No fixture corpus was generated locally. Only Python syntax parsing was performed. This command does not test QSC; native harness integration is still required.

## 4. Campaign test registry

Planning IDs are provisional and must be reconciled against the canonical catalogue before execution. The machine-readable [preflight register](preflight.json) contains the detailed targets and profiles. All targets remain `planned_not_executed`.

| ID | Objective | Applicability |
|---|---|---|
| `QSA-CHACHA-FUNC-001` | RFC 8439 quarter-round, block and stream KATs; block counter adaptation documented | required |
| `QSA-CHACHA-FUNC-002` | 256-bit independent reference equivalence and legacy 128-bit variant separately | required |
| `QSA-CHACHA-STATE-001` | Chunking, zero length, reinitialization, exact in-place, permitted buffer alignment | required |
| `QSA-CHACHA-STATE-002` | Counter capacity, final block, cached residual and checked failure output policy | required |
| `QSA-CHACHA-MEM-001` | Instrumented functional and state workload | required |
| `QSA-CHACHA-STATIC-001` | Diagnostics per material source configuration | required |
| `QSA-CHACHA-COV-001` | Function, line, branch and backend coverage | required |
| `QSA-CHACHA-CT-001` | Key initialization and representative distinct scalar/SIMD stream paths | required |
| `QSA-CHACHA-BIN-001` | Semantic binary review of scalar and SIMD regions and shared leaves | required |
| `QSA-CHACHA-BMC-001` | Bounded buffer and counter contracts, non-vacuity and unwinding | selected |
| `QSA-CHACHA-BINSEC-001` | Selected scalar secret-processing region at fixed public parameters | selected |
| `QSA-CHACHA-PERF-001` | Stream throughput by native compiler/backend profile | required |
| `QSA-POLY1305-FUNC-001` | RFC authenticator KATs and Appendix A arithmetic examples | required |
| `QSA-POLY1305-FUNC-002` | Independent integer-oracle equivalence; scalar and vector boundaries | required |
| `QSA-POLY1305-STATE-001` | Mixed update/blockupdate, empty input, finalize/reset/dispose and verify result | required |
| `QSA-POLY1305-MEM-001` | Instrumented functional and state workload | required |
| `QSA-POLY1305-STATIC-001` | Diagnostic disposition per material configuration | required |
| `QSA-POLY1305-COV-001` | Scalar and vector coverage; final reduction coverage | required |
| `QSA-POLY1305-CT-001` | Key processing, block arithmetic, final reduction and verification | required |
| `QSA-POLY1305-BIN-001` | Semantic review of arithmetic/reduction, comparison and erasure | required |
| `QSA-POLY1305-BMC-001` | Bounded arithmetic, buffer and lifecycle contracts | selected |
| `QSA-POLY1305-BINSEC-001` | Selected fixed-public-length scalar arithmetic and finalization region | selected |
| `QSA-POLY1305-DES-001` | Reconcile clamping, field arithmetic and tag encoding with RFC model | selected |
| `QSA-POLY1305-PERF-001` | Authenticator throughput and backend threshold profiles | selected |
| `QSA-AEAD-FUNC-001` | RFC 8439 AEAD known answers and independently generated records | required |
| `QSA-AEAD-FUNC-002` | Legacy key profile: independent record equivalence, separate from standard claim | required |
| `QSA-AEAD-STATE-001` | AAD framing, empty records, exact in-place, single-use context and reinitialization | required |
| `QSA-AEAD-STATE-002` | Authentication rejection, output preservation and context lifecycle | required |
| `QSA-AEAD-MEM-001` | Instrumented functional/state and invalid-record workload | required |
| `QSA-AEAD-STATIC-001` | AEAD and dependency diagnostics | required |
| `QSA-AEAD-COV-001` | Framing, lifecycle, acceptance and rejection coverage | required |
| `QSA-AEAD-CT-001` | Secret-processing regions and tag comparison with public validity separated | required |
| `QSA-AEAD-BIN-001` | Semantic binary review of derivation, processing, verification and erasure | required |
| `QSA-AEAD-BMC-001` | Bounded lengths, buffer and authenticated-output contracts | required |
| `QSA-AEAD-BINSEC-001` | Selected integration region with fixed public parameters | selected |
| `QSA-AEAD-FUZZ-001` | Bounded synthetic record correctness/rejection workload | required |
| `QSA-AEAD-THREAD-001` | Independent-context comparison to serial reference | selected |
| `QSA-AEAD-DES-001` | RFC composition assumptions, nonce ownership, length limits and QSC extensions | required |
| `QSA-AEAD-PERF-001` | Record throughput by native compiler/backend | required |

## 5. Execution and acceptance gates

Prepare all required native harnesses, deterministic fixtures, per-profile build checks, tool-specific control targets, run budgets, pinned tool versions, artifact paths and workflow together. Use established QSA-05A/QSA-04 infrastructure patterns without modifying shared files. Select GCC and Clang on Linux, MSVC on Windows and applicable native ARM64 profiles. Separate release, instrumentation, timing, and bounded/formal execution. Confirm actual compiler flags and CPU features before interpreting results. Use the QSA-INF-03 default timing plan of 1,000,000 observations and absolute t threshold 10 unless a pre-execution rationale approves a different plan; retain paired traces, measured class counts and actual control outcomes. Complete semantic review for exact binary identities, not merely disassembly extraction. Retain CBMC assumptions, bounds, unwinding and checker controls; BINSEC unknown/timeout remains unresolved. Run performance with declared units, warm-up, hardware identity and spread. Keep separate counts for each evidence class. Follow QSA-INF-02-PUB for the final browsable records, artifacts, claims and hashes. Include the final technical security assessment required by the current repository's `Assurance/Common/Technical-Security-Assessment.md`.

The design acceptance gate must reconcile the RFC model and documented QSC legacy extension separately; no construction-strength claim transfers automatically from a standard 256-bit key to a legacy 128-bit key. QSA-13A dependency claims require exact compatible implementations, configurations and reviewed assumptions. Threading is selective for independent contexts only; no concurrent shared-context claim is implied. Fuzzing is required for AEAD record processing, selective for standalone stateful interfaces. Detailed dispositions remain pending actual harness and dependency review.

## 6. Disposition and remaining preparation

This delivery contains source identity records, applicability planning, a reference oracle and provisional test IDs. It contains no native C/C++ harnesses, completed CI workflow, test logs, compiled binaries, executed test records, accepted claims or published results. No protected code or root evidence register was changed. No remote repository modifications or workflow launches occurred. The full QRCS Universal Software Engineering and Coding Standard could not be located in the accessible files. Obtain the authorized standard before certifying new native harness conformity, finish harness implementation and pinned infrastructure preflight, and launch all applicable independent jobs in one campaign. Do not publish this preflight as an assurance closeout.

## 7. Authority and references

- QSA-INF-03, page 19 and sections 01–14.
- QSA-INF-02, especially sections 01–06.
- QSA-INF-02-PUB, especially sections 03, 05–08 and 11.
- QRCS-FAPS-1.0 and QRCS-CLIPS-1.0.
- [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html) and [RFC 8439 with inline errata](https://www.rfc-editor.org/rfc/inline-errata/rfc8439.html).

## Preparation update

The QRCS Universal Software Engineering and Coding Standard v1.0 is now available. The proposed source baseline matches all ten inspected module and dependency blobs at the roadmap revision. The native draft, fixture encoder and manual-dispatch workflow are prepared for functional preflight only; no compilation or execution has taken place. See the [native preparation register](../../ChaCha/Configurations/native-preparation.json) for outstanding disciplines. Earlier missing-standard statements describe the historical preflight, not the current state.

## Coordinated preparation update

See the [extended preparation record](../../ChaCha/Configurations/extended-preparation.md) for the superseding 29-job hosted campaign and explicit outstanding acceptance obligations. No remote launch or execution has occurred.
