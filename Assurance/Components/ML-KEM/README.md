# ML-KEM assurance (QSA-07A)

Status: R1 core regression and independent reference qualification completed on owner-approved source revision; full assurance acceptance held pending extended verification.

Source baseline: [737eefa77d2a0f59a0fdf7efc10e85a132ac8c92](https://github.com/QRCS-CORP/QSC/commit/737eefa77d2a0f59a0fdf7efc10e85a132ac8c92).
Scope: native ML-KEM-512, ML-KEM-768, ML-KEM-1024 and the distinct QSC Kyber-1280 extension. The latter is not a FIPS 203 parameter set. No production source or shared assurance register is changed.

## Method and reproduction

[Harness](Harness/mlkem_vectors.c) · [Runner](Runners/qualify.py) · [Reference preparation](References/prepare_vectors.py) · [Applicability and planned groups](Configurations/campaign.json).

The runner checks protected-source identity, records host/compiler and build commands, obtains the four source-pinned NIST ACVP public fixture files, verifies their Git blob identities, and produces exact-length binary test inputs. All three standardized variants execute 80 public reference cases per interface. The four parameter-qualified modules execute 64 deterministic public-seed round trips each; the selected interface runs one of three TLS security-class selections. The fixed-size APIs require correctly allocated buffers. Round trips do not substitute for independent reference comparisons.

Release jobs retain compiled disassembly, operation-clock observations and binary identity. Sanitizer and coverage jobs retain distinct execution logs and instrumented artifacts. Static diagnostics are retained for review, not treated as evidence of absence of defects. All input material is public fixture data. No production credentials, keys or external system testing are used.

## Dependencies and remaining scope

QSA-01 SHAKE/SHA-3, QSA-06 randomness and QSA-13A memory/integer foundations are tracked independently. Native callers receive randomness through their documented callback; no repeat of provider qualification is planned.

The core workflow does not establish formal, relational, statistical timing, full independent reference coverage for Kyber-1280, or coverage-guided fuzzing results. These require separate reviewed targets and evidence. Disassembly capture alone is not semantic machine-code verification. This preparation record is not an acceptance report.

[Master assurance catalogue](../../README.md).

## R1 baseline transition

The owner-approved AVX2 bounds and ARM64 arithmetic corrections are present in the pinned revision. The original core run, including three sanitizer failures and a successful retry of the cancelled macOS sanitizer job, is retained at https://github.com/QRCS-CORP/QSC/actions/runs/49603742566. New tests on the amended source are reported separately; original results are not relabelled.

## R1 executed results

[Corrected-source qualification report](Results/README.md) and [machine-readable register](Results/r1-results.json). All 24 jobs passed, with 24 archives and 1,153 internal manifest entries verified. Full assurance acceptance remains held for the extended disciplines and dependency acceptance.
