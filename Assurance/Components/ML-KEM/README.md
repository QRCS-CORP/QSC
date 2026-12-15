# ML-KEM assurance (QSA-07A)

Status: prepared for core qualification execution; no results accepted yet.

Source baseline: [d1d0ae13568e8afe80981ce0dad483c2fd0cad7f](https://github.com/QRCS-CORP/QSC/commit/d1d0ae13568e8afe80981ce0dad483c2fd0cad7f).
Scope: native ML-KEM-512, ML-KEM-768, ML-KEM-1024 and the distinct QSC Kyber-1280 extension. The latter is not a FIPS 203 parameter set. No production source or shared assurance register is changed.

## Method and reproduction

[Harness](Harness/mlkem_vectors.c) · [Runner](Runners/qualify.py) · [Reference preparation](References/prepare_vectors.py) · [Applicability and planned groups](Configurations/campaign.json).

The runner checks protected-source identity, records host/compiler and build commands, obtains the four source-pinned NIST ACVP public fixture files, verifies their Git blob identities, and produces exact-length binary test inputs. All three standardized variants execute 80 public reference cases per interface. The four parameter-qualified modules execute 64 deterministic public-seed round trips each; the selected interface runs one of three TLS security-class selections. The fixed-size APIs require correctly allocated buffers. Round trips do not substitute for independent reference comparisons.

Release jobs retain compiled disassembly, operation-clock observations and binary identity. Sanitizer and coverage jobs retain distinct execution logs and instrumented artifacts. Static diagnostics are retained for review, not treated as evidence of absence of defects. All input material is public fixture data. No production credentials, keys or external system testing are used.

## Dependencies and remaining scope

QSA-01 SHAKE/SHA-3, QSA-06 randomness and QSA-13A memory/integer foundations are tracked independently. Native callers receive randomness through their documented callback; no repeat of provider qualification is planned.

The core workflow does not establish formal, relational, statistical timing, full independent reference coverage for Kyber-1280, or coverage-guided fuzzing results. These require separate reviewed targets and evidence. Disassembly capture alone is not semantic machine-code verification. This preparation record is not an acceptance report.

[Master assurance catalogue](../../README.md).
