# SHA-3 static analysis

[Execution index](README.md) · [Component report](../README.md)

Both recorded static analysis observations completed without diagnostics. The finding applies to the files and compiler settings identified in the two rows.

[Current SHA3 assessment](../../../../Assurance-Reports/Components/SHA3.md#4-final-technical-security-assessment) · [Reading the methods](../../../../Assurance-Reports/Methods.md)

| Test | Profile and run ID | Measured outcome | Runner | Configuration and result | Primary evidence |
|---|---|---|---|---|---|
| [QSC-SHA3-STATIC-001](Tests/QSC-SHA3-STATIC-001.json) | primary/scalar / 48189843907 | executed_no_diagnostics; 0 warnings | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_analysis.py) · [Workflow](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/.github/workflows/assurance-sha3-closeout.yml) | [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/analysis.json) · [Raw result](../../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-analysis/results.json) | [static-sha3.log](../../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-analysis/static-sha3.log) |
| [QSC-SHA3-STATIC-001](Tests/QSC-SHA3-STATIC-001.json) | static/scalar / 48152572844 | executed_no_diagnostics; 0 warnings | [Runner](https://github.com/QRCS-CORP/QSC/blob/4bf0f919422567b00723f112a40f6997ddc10e67/Assurance/Common/Runners/gcc_analysis.py) · [Workflow](https://github.com/QRCS-CORP/QSC/blob/4bf0f919422567b00723f112a40f6997ddc10e67/.github/workflows/assurance-sha3-analysis.yml) | [Settings](https://github.com/QRCS-CORP/QSC/blob/4bf0f919422567b00723f112a40f6997ddc10e67/Assurance/Components/SHA3/analysis.json) · [Raw result](../../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/static/results.json) | [static-sha3.log](../../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/static/static-sha3.log) |
