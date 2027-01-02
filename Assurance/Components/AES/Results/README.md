# AES qualification — execution and primary evidence

The 26 jobs compared encrypted and recovered bytes, checked mode-specific state and exercised authentication decisions. All 764 recorded groups passed across 11 profiles. QRCS accepted the automated checks on the measured builds. The result applies to the mode, implementation and instruction set named in each record.

[Read the AES assessment](../../../../Assurance-Reports/Components/AES.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L44)

[Component report](../README.md) · [Technical assessment](../Analysis/README.md) · [Current structured qualification](current-qualification.json) · [Historical structured results](results.json) · [Artifacts](artifacts.json) · [Claims](claims.json) · [Coverage](coverage.json) · [Applicability](applicability.json)

The execution tables identify the original runner, configuration, result and retained log for each registered execution. The functional tables contain repeated profile executions of each named group.

## Current qualification executions

The current source-pinned campaign completed six workflows and 26 intended jobs across eleven compiler/backend profiles. All 764 release and sanitizer named group executions passed. All 58 production timing target/profile executions remained below threshold 10 (maximum absolute t-statistic 3.621476); all 18 synthetic timing controls qualified. Eight distinct CBMC and eight distinct BINSEC production target IDs have verified results. The current GCC core and extended scalar analyzer executions recorded zero diagnostics.

Production revision: `59c71450e00eb0d336fd5fe373176447df57e377`. Assurance revision: `1a46e3ef649212280127b6856efc821c581a1b43`.

| Workflow | Primary evidence and downloadable artifacts |
|---|---|
| Extended qualification | [50434828536](https://github.com/QRCS-CORP/QSC/actions/runs/50434828536) |
| Core scalar functional and analysis | [50434869119](https://github.com/QRCS-CORP/QSC/actions/runs/50434869119) |
| Core timing | [50434889733](https://github.com/QRCS-CORP/QSC/actions/runs/50434889733) |
| Core CBMC | [50434908176](https://github.com/QRCS-CORP/QSC/actions/runs/50434908176) |
| Core BINSEC | [50434926044](https://github.com/QRCS-CORP/QSC/actions/runs/50434926044) |
| Alternate HBA CBMC | [50434945990](https://github.com/QRCS-CORP/QSC/actions/runs/50434945990) |

The 764 group executions comprise 28 core and 736 extended release and sanitizer executions. The extended profiles cover both HBA configurations. Nine positive and nine negative synthetic timing controls qualified. The initial Clang VAES-512 timing attempt is superseded by its successful retry. Each workflow retains structured results, commands, logs and checksums. The following tables index historical repository-resident records separately.

## Functional qualification

| Test group | Indexed executions | Evidence |
|---|---:|---|
| AES-128 ECB ([QSC-AES-FUNC-001](Tests/QSC-AES-FUNC-001.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-001.md) |
| AES-128 CBC direct blocks ([QSC-AES-FUNC-002](Tests/QSC-AES-FUNC-002.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-002.md) |
| AES-128 CBC padded ([QSC-AES-FUNC-003](Tests/QSC-AES-FUNC-003.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-003.md) |
| AES-128 CTR big-endian ([QSC-AES-FUNC-004](Tests/QSC-AES-FUNC-004.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-004.md) |
| AES-128 CTR little-endian ([QSC-AES-FUNC-005](Tests/QSC-AES-FUNC-005.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-005.md) |
| AES-128 GCM ([QSC-AES-FUNC-006](Tests/QSC-AES-FUNC-006.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-006.md) |
| AES-256 ECB ([QSC-AES-FUNC-007](Tests/QSC-AES-FUNC-007.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-007.md) |
| AES-256 CBC direct blocks ([QSC-AES-FUNC-008](Tests/QSC-AES-FUNC-008.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-008.md) |
| AES-256 CBC padded ([QSC-AES-FUNC-009](Tests/QSC-AES-FUNC-009.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-009.md) |
| AES-256 CTR big-endian ([QSC-AES-FUNC-010](Tests/QSC-AES-FUNC-010.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-010.md) |
| AES-256 CTR little-endian ([QSC-AES-FUNC-011](Tests/QSC-AES-FUNC-011.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-011.md) |
| AES-256 GCM ([QSC-AES-FUNC-012](Tests/QSC-AES-FUNC-012.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-012.md) |
| HBA-256 reference and authentication ([QSC-AES-FUNC-013](Tests/QSC-AES-FUNC-013.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-013.md) |
| PKCS#7 valid and invalid padding ([QSC-AES-FUNC-014](Tests/QSC-AES-FUNC-014.json)) | 48 | [Execution table](Executions-QSC-AES-FUNC-014.md) |
| HBA cumulative associated-data boundary | 46 | [Execution table](Executions-QSC-AES-EXT-001.md) |
| GCM truncated-tag boundary | 46 | [Execution table](Executions-QSC-AES-EXT-002.md) |

## Implementation verification and engineering evidence

| Discipline | Indexed executions | Evidence |
|---|---:|---|
| Timing (including controls) | 76 | [Execution table](Executions-timing.md) |
| CBMC (including controls) | 14 | [Execution table](Executions-cbmc.md) |
| BINSEC (including controls) | 12 | [Execution table](Executions-binsec.md) |
| Coverage | 3 | [Execution table](Executions-coverage.md) |
| Static analysis | 3 | [Execution table](Executions-static.md) |
| Binary inventories | 23 | [Execution table](Executions-binary.md) |
| Fuzzing | 2 | [Execution table](Executions-fuzz.md) |

Production timing measurements comprise 58 target/profile executions and 57,987,240 observations. Synthetic controls qualify the measurement procedure and are not AES production measurements. Formal verification controls are likewise distinct from the verified production targets.

Original tool observations and per-profile settings remain in the individual test JSON records and linked primary evidence. Review dispositions are maintained in the [technical assessment](../Analysis/README.md).
