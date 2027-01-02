# AES static analysis

[Execution index](README.md) · [Component report](../README.md)

The original analyzer runs recorded warnings for review. The current AES assessment distinguishes those observations from the subsequent diagnostic disposition.

[Current AES assessment](../../../../Assurance-Reports/Components/AES.md#4-final-technical-security-assessment) · [Reading the methods](../../../../Assurance-Reports/Methods.md)

| Test | Profile and run ID | Measured outcome | Runner | Configuration and result | Primary evidence |
|---|---|---|---|---|---|
| [QSA-03B-STATIC](Tests/QSA-03B-STATIC.json) | gcc/scalar/kmac / 48677226796 | review_required; 3 warnings | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Workflow](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) | [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [Raw result](Primary/16470532694/results.json) | [static-analysis.log](Primary/16470532694/kmac/static-analysis.log) |
| [QSA-03B-STATIC](Tests/QSA-03B-STATIC.json) | gcc/scalar/hkdf / 48677226796 | review_required; 3 warnings | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Workflow](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) | [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [Raw result](Primary/16470532694/results.json) | [static-analysis.log](Primary/16470532694/hkdf/static-analysis.log) |
| [QSC-AES-STATIC-001](Tests/QSC-AES-STATIC-001.json) | core/scalar / 48461717546 | review_required; 1 warnings | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_analysis.py) · [Workflow](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/.github/workflows/assurance-aes.yml) | [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/analysis.json) · [Raw result](Primary/16361454165/qsa-aes-analysis/results.json) | [static-aes.log](Primary/16361454165/qsa-aes-analysis/static-aes.log) |
