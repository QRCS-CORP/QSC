# AES source coverage

[Execution index](README.md) · [Component report](../README.md)

The coverage jobs counted the source locations reached on the configured builds. Each row identifies a completed measurement. Use the profile totals in the component report to interpret the exercised paths and remaining gaps.

[Current AES assessment](../../../../Assurance-Reports/Components/AES.md#4-final-technical-security-assessment) · [Reading the methods](../../../../Assurance-Reports/Methods.md)

| Test | Profile and run ID | Measured outcome | Runner | Configuration and result | Primary evidence |
|---|---|---|---|---|---|
| [QSA-03B-COVERAGE](Tests/QSA-03B-COVERAGE.json) | gcc/scalar/kmac / 48677226796 | executed | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Workflow](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) | [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [Raw result](Primary/16470532694/results.json) | [coverage-report.log](Primary/16470532694/kmac/coverage-report.log) |
| [QSA-03B-COVERAGE](Tests/QSA-03B-COVERAGE.json) | gcc/scalar/hkdf / 48677226796 | executed | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Workflow](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) | [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [Raw result](Primary/16470532694/results.json) | [coverage-report.log](Primary/16470532694/hkdf/coverage-report.log) |
| [QSC-AES-COV-001](Tests/QSC-AES-COV-001.json) | core/scalar / 48461717546 | executed | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_analysis.py) · [Workflow](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/.github/workflows/assurance-aes.yml) | [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/analysis.json) · [Raw result](Primary/16361454165/qsa-aes-analysis/results.json) | [coverage-run.log](Primary/16361454165/qsa-aes-analysis/coverage-run.log) · [coverage-link.log](Primary/16361454165/qsa-aes-analysis/coverage-link.log) |
