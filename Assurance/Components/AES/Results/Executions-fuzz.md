# AES generated input checks

[Execution index](README.md) · [Component report](../README.md)

Both bounded campaigns completed the configured input budget. The results describe the inputs exercised during each recorded interval.

[Current AES assessment](../../../../Assurance-Reports/Components/AES.md#4-final-technical-security-assessment) · [Reading the methods](../../../../Assurance-Reports/Methods.md)

| Test | Profile and run ID | Measured outcome | Runner | Configuration and result | Primary evidence |
|---|---|---|---|---|---|
| [QSA-03B-FUZZ](Tests/QSA-03B-FUZZ.json) | clang/scalar/kmac / 48677226796 | completed_bounded_campaign; 100000 executions in 21 s | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Workflow](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) | [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [Raw result](Primary/16470905794/results.json) | [fuzz.log](Primary/16470905794/kmac/fuzz.log) |
| [QSA-03B-FUZZ](Tests/QSA-03B-FUZZ.json) | clang/scalar/hkdf / 48677226796 | completed_bounded_campaign; 100000 executions in 20 s | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Workflow](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) | [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [Raw result](Primary/16470905794/results.json) | [fuzz.log](Primary/16470905794/hkdf/fuzz.log) |
