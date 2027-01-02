# QSA-05C test and archive index

All 28 jobs and 78 named groups passed. The comparison checked the computed tag bytes and the arithmetic used to produce them. The implementation observations cover the measured builds. The Lean report separately identifies the input and nonce conditions for its conclusions.

[Read the QMAC assessment](../../../../Assurance-Reports/Components/QMAC.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L655)

[Component report](../README.md) | [Results](results.json) | [Archive register](artifacts.json) | [Coverage and static evidence](coverage.json)

| Test ID | Indexed executions | Recorded outcomes (all attempts) |
|---|---:|---|
| [QSA-QMAC-BINSEC-001](Tests/QSA-QMAC-BINSEC-001.json) | 1 | verified: 1 |
| [QSA-QMAC-BINSEC-002](Tests/QSA-QMAC-BINSEC-002.json) | 1 | verified: 1 |
| [QSA-QMAC-BINSEC-CONTROL-001](Tests/QSA-QMAC-BINSEC-CONTROL-001.json) | 1 | control_qualified: 1 |
| [QSA-QMAC-BINSEC-CONTROL-002](Tests/QSA-QMAC-BINSEC-CONTROL-002.json) | 1 | control_qualified: 1 |
| [QSA-QMAC-BMC-001](Tests/QSA-QMAC-BMC-001.json) | 1 | verified: 1 |
| [QSA-QMAC-BMC-002](Tests/QSA-QMAC-BMC-002.json) | 1 | verified: 1 |
| [QSA-QMAC-BMC-CONTROL-001](Tests/QSA-QMAC-BMC-CONTROL-001.json) | 1 | control_qualified: 1 |
| [QSA-QMAC-BMC-CONTROL-002](Tests/QSA-QMAC-BMC-CONTROL-002.json) | 1 | control_qualified: 1 |
| [QSA-QMAC-CT-001](Tests/QSA-QMAC-CT-001.json) | 3 | no_timing_difference_detected: 3 |
| [QSA-QMAC-CT-002](Tests/QSA-QMAC-CT-002.json) | 3 | no_timing_difference_detected: 3 |
| [QSA-QMAC-CT-CONTROL-001](Tests/QSA-QMAC-CT-CONTROL-001.json) | 3 | control_qualified: 3 |
| [QSA-QMAC-CT-CONTROL-002](Tests/QSA-QMAC-CT-CONTROL-002.json) | 3 | control_qualified: 3 |
| [QSA-QMAC-DES-001](Tests/QSA-QMAC-DES-001.json) | 1 | recomputed: 1 |
| [QSA-QMAC-FIELD-001](Tests/QSA-QMAC-FIELD-001.json) | 26 | PASS: 26 |
| [QSA-QMAC-FUNC-001](Tests/QSA-QMAC-FUNC-001.json) | 26 | PASS: 26 |
| [QSA-QMAC-FUZZ-001](Tests/QSA-QMAC-FUZZ-001.json) | 1 | executed_review_pending: 1 |
| [QSA-QMAC-PERF-001](Tests/QSA-QMAC-PERF-001.json) | 6 | recorded: 6 |
| [QSA-QMAC-PERF-002](Tests/QSA-QMAC-PERF-002.json) | 6 | recorded: 6 |
| [QSA-QMAC-PERF-003](Tests/QSA-QMAC-PERF-003.json) | 6 | recorded: 6 |
| [QSA-QMAC-STATE-001](Tests/QSA-QMAC-STATE-001.json) | 26 | PASS: 26 |
| [QSA-QMAC-THREAD-001](Tests/QSA-QMAC-THREAD-001.json) | 1 | executed_review_pending: 1 |

## Primary archives

| Archive | Selection | Internal manifest entries verified |
|---|---|---:|
| [qsa05c-timing-clang-scalar-49204590042-1](Archives/github-actions-artifact-16714585422.zip) | current | 17 |
| [qsa05c-native-gcc-arm-49204590042-1](Archives/github-actions-artifact-16714580619.zip) | current | 35 |
| [qsa05c-timing-gcc-scalar-49204590042-1](Archives/github-actions-artifact-16714580354.zip) | current | 17 |
| [qsa05c-timing-gcc-pclmul-49204590042-1](Archives/github-actions-artifact-16714540555.zip) | current | 17 |
| [qsa05c-cbmc-49204590042-1](Archives/github-actions-artifact-16714526156.zip) | current | 20 |
| [qsa05c-native-clang-arm-49204590042-1](Archives/github-actions-artifact-16714515441.zip) | current | 18 |
| [qsa05c-native-gcc-avx2-49204590042-1](Archives/github-actions-artifact-16714470404.zip) | current | 35 |
| [qsa05c-native-clang-avx2-49204590042-1](Archives/github-actions-artifact-16714431325.zip) | current | 18 |
| [qsa05c-performance-pclmul-49204590042-1](Archives/github-actions-artifact-16714406253.zip) | current | 9 |
| [qsa05c-fuzz-49204590042-1](Archives/github-actions-artifact-16714376087.zip) | current | 30 |
| [qsa05c-preflight-49204590042-1](Archives/github-actions-artifact-16714371262.zip) | current | 0 |
| [qsa05c-performance-arm-scalar-49204590042-1](Archives/github-actions-artifact-16714271312.zip) | current | 9 |
| [qsa05c-native-clang-arm-scalar-49204590042-1](Archives/github-actions-artifact-16714232537.zip) | current | 18 |
| [qsa05c-native-gcc-scalar-49204590042-1](Archives/github-actions-artifact-16714201207.zip) | current | 35 |
| [qsa05c-native-clang-avx512-49204590042-1](Archives/github-actions-artifact-16714156312.zip) | current | 18 |
| [qsa05c-binsec-49204590042-1](Archives/github-actions-artifact-16714088002.zip) | current | 45 |
| [qsa05c-performance-avx2-49204590042-1](Archives/github-actions-artifact-16713957367.zip) | current | 9 |
| [qsa05c-native-clang-scalar-49204590042-1](Archives/github-actions-artifact-16713729812.zip) | current | 18 |
| [qsa05c-performance-arm-49204590042-1](Archives/github-actions-artifact-16713719880.zip) | current | 9 |
| [qsa05c-native-gcc-pclmul-49204590042-1](Archives/github-actions-artifact-16713672977.zip) | current | 35 |
| [qsa05c-thread-49204590042-1](Archives/github-actions-artifact-16713668934.zip) | current | 9 |
| [qsa05c-native-gcc-avx512-49204590042-1](Archives/github-actions-artifact-16713639107.zip) | current | 35 |
| [qsa05c-design-49204590042-1](Archives/github-actions-artifact-16713629004.zip) | current | 1 |
| [qsa05c-native-gcc-arm-scalar-49204590042-1](Archives/github-actions-artifact-16713603091.zip) | current | 35 |
| [qsa05c-performance-scalar-49204590042-1](Archives/github-actions-artifact-16713448411.zip) | current | 9 |
| [qsa05c-performance-avx512-49204590042-1](Archives/github-actions-artifact-16713384333.zip) | current | 9 |
| [qsa05c-native-clang-pclmul-49204590042-1](Archives/github-actions-artifact-16713079528.zip) | current | 18 |
| [qsa05c-native-msvc-scalar-49204590042-1](Archives/github-actions-artifact-16712979882.zip) | current | 26 |
