# QSA-05C QMAC qualification

The status below describes the initial plan. The later implementation review records 28 passing jobs and 78 passing groups.

[Implementation results](../../../../Assurance-Reports/Components/QMAC.md) · [Model evidence](../../../../Assurance-Reports/Lean4/QMAC.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/QMAC/Configurations/initial-readme.md)

**Status: Prepared for GitHub-hosted execution; no accepted evidence yet.**

Source: `8d2ed568276a8009cf4bea8181640ee149c71a46`. The campaign is limited to QMAC and its direct dependencies. No production or existing test source changes are included. `Configurations/campaign.json` identifies the matrix. `References/reference.py` independently derives fixtures with PyCryptodome 3.23.0 and integer polynomial arithmetic. The four existing vectors are frozen; a mismatch blocks the oracle rather than altering expectations. 49 full tag fixtures include empty streaming and boundary lengths; 641 field products isolate actual scalar or hardware multiplication. Repeated synthetic vector computations are test comparisons only.

## Primary evidence

The workflow retains independent reference metadata, build and test logs, sanitizer runs, compiler and CPU inventory, source hashes, disassembly, GCC static/coverage reports, timing observations and controls, dynamic-test reports, bounded formal logs and the separate field model. The status `executed_review_pending` is not an acceptance verdict. Timing results are screens, not universal constant-time proofs. The model checks the mathematical field independently of the C implementation. The existing CSX formal runner is pinned by blob identity and not modified.

## Open acceptance obligations

Review all actual artifacts, verify static warnings and coverage, inspect semantic binary paths, reconcile the formal paper and specification, verify dependencies, scope the field proof and key-use assumptions. MSVC accelerated profiles and Windows ARM remain pending. The one-shot legacy API requires a nonempty message; empty data is covered by initialize/finalize. No native tag verification API exists; integrating callers own tag comparison and nonce policy. No external-system tests or operational attack cases are included. See `Design/README.md`.
