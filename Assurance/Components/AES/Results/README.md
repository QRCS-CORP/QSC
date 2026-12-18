# AES qualification — execution and primary evidence

[Component report](../README.md) · [Technical assessment](../Analysis/README.md) · [Structured results](results.json) · [Artifacts](artifacts.json) · [Claims](claims.json) · [Coverage](coverage.json) · [Applicability](applicability.json)

The execution tables identify the original runner, configuration, result and retained log for each registered execution. The functional tables contain repeated profile executions of each named group.

## Functional qualification

| Test group | Indexed executions | Evidence |
|---|---:|---|
| QSC-AES-FUNC-001 | 48 | [Execution table](Executions-QSC-AES-FUNC-001.md) |
| QSC-AES-FUNC-002 | 48 | [Execution table](Executions-QSC-AES-FUNC-002.md) |
| QSC-AES-FUNC-003 | 48 | [Execution table](Executions-QSC-AES-FUNC-003.md) |
| QSC-AES-FUNC-004 | 48 | [Execution table](Executions-QSC-AES-FUNC-004.md) |
| QSC-AES-FUNC-005 | 48 | [Execution table](Executions-QSC-AES-FUNC-005.md) |
| QSC-AES-FUNC-006 | 48 | [Execution table](Executions-QSC-AES-FUNC-006.md) |
| QSC-AES-FUNC-007 | 48 | [Execution table](Executions-QSC-AES-FUNC-007.md) |
| QSC-AES-FUNC-008 | 48 | [Execution table](Executions-QSC-AES-FUNC-008.md) |
| QSC-AES-FUNC-009 | 48 | [Execution table](Executions-QSC-AES-FUNC-009.md) |
| QSC-AES-FUNC-010 | 48 | [Execution table](Executions-QSC-AES-FUNC-010.md) |
| QSC-AES-FUNC-011 | 48 | [Execution table](Executions-QSC-AES-FUNC-011.md) |
| QSC-AES-FUNC-012 | 48 | [Execution table](Executions-QSC-AES-FUNC-012.md) |
| QSC-AES-FUNC-013 | 48 | [Execution table](Executions-QSC-AES-FUNC-013.md) |
| QSC-AES-FUNC-014 | 48 | [Execution table](Executions-QSC-AES-FUNC-014.md) |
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
