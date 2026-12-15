# QSA-14A technical assessment

The tested foundation contracts have positive implementation evidence at the identified source and configuration. Acceptance is limited to the measured and verified properties.

## Findings

- TSan completed without reported race diagnostics for the executed synchronized task workload; event API was not exercised.
- Shared compilation diagnostic: testutils.c:280 ignores fgets return value in the existing interactive helper. Not exercised by the noninteractive driver; review separately without modifying protected tests.
- All seven remediated supplemental jobs passed; original Debug assertion reproduced and retained as historical evidence. Debug event tests, TSan and ASan/UBSan logs verified.
- Original failed coverage run is not counted as valid coverage; corrected event.c has a different executable-line denominator.
- Existing offline CAVP workflow automatically triggered by the source edit (run 49465618634); not counted in the supplemental matrix.

## Remaining acceptance obligations

- Retain separate original and remediated source identities; integrate only qualified event.c repair during acceptance.
- Residual event/async/threadpool applicability, cancellation, allocation-failure and bounded ownership/state analysis remain open.

## Source remediation

The event-disposal guard was qualified across seven supplemental profiles. Earlier evidence remains bound to the original source. The separate [offline CAVP run](https://github.com/QRCS-CORP/QSC/actions/runs/49465618634) failed during SLH-DSA parameter compilation because the offline source inventory included retired signature compilation units. The [source-inventory correction](https://github.com/QRCS-CORP/QSC/commit/0049add30e774eda6f4e6a38e5930ded142a036d) resolved the compilation failure. All six replacement platform and security-class configurations and the consolidated report [passed](https://github.com/QRCS-CORP/QSC/actions/runs/49474615679), with the recorded verdict OFFLINE PASS WITH COVERAGE GAPS. These offline runs are outside the foundation execution totals.

[Initial review](collective-review.json) | [Supplemental review](supplemental-review.json) | [Primary evidence](../Results/README.md)
