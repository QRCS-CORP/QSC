# QSA-16 test and archive index

The combined ChaCha and Poly1305 campaign passed all 29 intended jobs. Its 312 group executions include 104 checks of the stream interface. The shared total includes the standalone Poly1305 checks. Identify the interface before applying a result to a record format.

[Read the ChaCha assessment](../../../../Assurance-Reports/Components/ChaCha.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L580)

[Component report](../README.md) | [Results](results.json) | [Archive register](artifacts.json) | [Coverage and static evidence](coverage.json)

| Test ID | Indexed executions | Recorded outcomes (all attempts) |
|---|---:|---|
| [QSA-16-BINSEC-CONTROL-001](Tests/QSA-16-BINSEC-CONTROL-001.json) | 1 | control_qualified: 1 |
| [QSA-16-BINSEC-CONTROL-002](Tests/QSA-16-BINSEC-CONTROL-002.json) | 1 | control_qualified: 1 |
| [QSA-16-BMC-CONTROL-001](Tests/QSA-16-BMC-CONTROL-001.json) | 1 | control_qualified: 1 |
| [QSA-16-BMC-CONTROL-002](Tests/QSA-16-BMC-CONTROL-002.json) | 1 | control_qualified: 1 |
| [QSA-16-CT-AEAD-17](Tests/QSA-16-CT-AEAD-17.json) | 5 | no_timing_difference_detected: 5 |
| [QSA-16-CT-NEGATIVE-CONTROL](Tests/QSA-16-CT-NEGATIVE-CONTROL.json) | 5 | control_qualified: 5 |
| [QSA-16-CT-POLY-17](Tests/QSA-16-CT-POLY-17.json) | 5 | no_timing_difference_detected: 5 |
| [QSA-16-CT-POLY-8320](Tests/QSA-16-CT-POLY-8320.json) | 3 | no_timing_difference_detected: 3 |
| [QSA-16-CT-POSITIVE-CONTROL](Tests/QSA-16-CT-POSITIVE-CONTROL.json) | 5 | control_qualified: 5 |
| [QSA-16-CT-STREAM-64](Tests/QSA-16-CT-STREAM-64.json) | 5 | no_timing_difference_detected: 5 |
| [QSA-16-CT-STREAM-8320](Tests/QSA-16-CT-STREAM-8320.json) | 3 | no_timing_difference_detected: 3 |
| [QSA-AEAD-BINSEC-001](Tests/QSA-AEAD-BINSEC-001.json) | 1 | verified: 1 |
| [QSA-AEAD-BMC-001](Tests/QSA-AEAD-BMC-001.json) | 1 | verified: 1 |
| [QSA-AEAD-FUNC-001](Tests/QSA-AEAD-FUNC-001.json) | 26 | PASS: 26 |
| [QSA-AEAD-FUNC-001-KAT](Tests/QSA-AEAD-FUNC-001-KAT.json) | 26 | PASS: 26 |
| [QSA-AEAD-FUNC-002](Tests/QSA-AEAD-FUNC-002.json) | 26 | PASS: 26 |
| [QSA-AEAD-FUZZ-001](Tests/QSA-AEAD-FUZZ-001.json) | 1 | executed_review_pending: 1 |
| [QSA-AEAD-PERF-001](Tests/QSA-AEAD-PERF-001.json) | 12 | recorded: 12 |
| [QSA-AEAD-STATE-001](Tests/QSA-AEAD-STATE-001.json) | 26 | PASS: 26 |
| [QSA-AEAD-STATE-002](Tests/QSA-AEAD-STATE-002.json) | 26 | PASS: 26 |
| [QSA-AEAD-THREAD-001](Tests/QSA-AEAD-THREAD-001.json) | 1 | executed_review_pending: 1 |
| [QSA-CHACHA-BINSEC-001](Tests/QSA-CHACHA-BINSEC-001.json) | 1 | verified: 1 |
| [QSA-CHACHA-BMC-001](Tests/QSA-CHACHA-BMC-001.json) | 1 | verified: 1 |
| [QSA-CHACHA-FUNC-001](Tests/QSA-CHACHA-FUNC-001.json) | 26 | PASS: 26 |
| [QSA-CHACHA-FUNC-002](Tests/QSA-CHACHA-FUNC-002.json) | 26 | PASS: 26 |
| [QSA-CHACHA-PERF-001](Tests/QSA-CHACHA-PERF-001.json) | 12 | recorded: 12 |
| [QSA-CHACHA-STATE-001](Tests/QSA-CHACHA-STATE-001.json) | 26 | PASS: 26 |
| [QSA-CHACHA-STATE-002](Tests/QSA-CHACHA-STATE-002.json) | 26 | PASS: 26 |
| [QSA-POLY1305-BINSEC-001](Tests/QSA-POLY1305-BINSEC-001.json) | 1 | verified: 1 |
| [QSA-POLY1305-BMC-001](Tests/QSA-POLY1305-BMC-001.json) | 1 | verified: 1 |
| [QSA-POLY1305-FUNC-001](Tests/QSA-POLY1305-FUNC-001.json) | 26 | PASS: 26 |
| [QSA-POLY1305-FUNC-002](Tests/QSA-POLY1305-FUNC-002.json) | 26 | PASS: 26 |
| [QSA-POLY1305-PERF-001](Tests/QSA-POLY1305-PERF-001.json) | 12 | recorded: 12 |
| [QSA-POLY1305-STATE-001](Tests/QSA-POLY1305-STATE-001.json) | 26 | PASS: 26 |

## Primary archives

| Archive | Selection | Internal manifest entries verified |
|---|---|---:|
| [qsa16-timing-gcc-avx512-49215961666-2](Archives/github-actions-artifact-16720245661.zip) | current | 23 |
| [qsa16-native-gcc-avx512-49215961666-2](Archives/github-actions-artifact-16720175921.zip) | current | 46 |
| [qsa16-performance-avx512-49215961666-1](Archives/github-actions-artifact-16719445145.zip) | current | 9 |
| [qsa16-native-msvc-scalar-49215961666-1](Archives/github-actions-artifact-16719320635.zip) | current | 29 |
| [qsa16-native-clang-scalar-49215961666-1](Archives/github-actions-artifact-16719265675.zip) | current | 21 |
| [qsa16-preflight-49215961666-1](Archives/github-actions-artifact-16719235510.zip) | current | 1 |
| [qsa16-performance-arm-49215961666-1](Archives/github-actions-artifact-16719180751.zip) | current | 9 |
| [qsa16-native-clang-avx2-49215961666-1](Archives/github-actions-artifact-16719107266.zip) | current | 21 |
| [qsa16-native-gcc-arm-scalar-49215961666-1](Archives/github-actions-artifact-16719071373.zip) | current | 42 |
| [qsa16-native-clang-arm-49215961666-1](Archives/github-actions-artifact-16719061274.zip) | current | 21 |
| [qsa16-native-gcc-scalar-49215961666-1](Archives/github-actions-artifact-16719011313.zip) | current | 42 |
| [qsa16-thread-49215961666-1](Archives/github-actions-artifact-16718966429.zip) | current | 9 |
| [qsa16-native-gcc-avx512-49215961666-1](Archives/github-actions-artifact-16718961343.zip) | superseded | 3 |
| [qsa16-timing-gcc-avx-49215961666-1](Archives/github-actions-artifact-16718902754.zip) | current | 23 |
| [qsa16-performance-arm-scalar-49215961666-1](Archives/github-actions-artifact-16718871989.zip) | current | 9 |
| [qsa16-cbmc-49215961666-1](Archives/github-actions-artifact-16718827200.zip) | current | 23 |
| [qsa16-native-clang-avx512-49215961666-1](Archives/github-actions-artifact-16718768445.zip) | current | 21 |
| [qsa16-timing-gcc-avx2-49215961666-1](Archives/github-actions-artifact-16718741970.zip) | current | 23 |
| [qsa16-native-clang-arm-scalar-49215961666-1](Archives/github-actions-artifact-16718737613.zip) | current | 21 |
| [qsa16-timing-gcc-avx512-49215961666-1](Archives/github-actions-artifact-16718721932.zip) | superseded | 3 |
| [qsa16-timing-gcc-scalar-49215961666-1](Archives/github-actions-artifact-16718672693.zip) | current | 19 |
| [qsa16-native-gcc-avx2-49215961666-1](Archives/github-actions-artifact-16718623974.zip) | current | 45 |
| [qsa16-performance-avx2-49215961666-1](Archives/github-actions-artifact-16718602682.zip) | current | 9 |
| [qsa16-performance-scalar-49215961666-1](Archives/github-actions-artifact-16718589294.zip) | current | 9 |
| [qsa16-binsec-49215961666-1](Archives/github-actions-artifact-16718528882.zip) | current | 50 |
| [qsa16-native-gcc-arm-49215961666-1](Archives/github-actions-artifact-16718438533.zip) | current | 43 |
| [qsa16-native-gcc-avx-49215961666-1](Archives/github-actions-artifact-16718424975.zip) | current | 43 |
| [qsa16-timing-clang-scalar-49215961666-1](Archives/github-actions-artifact-16718214195.zip) | current | 19 |
| [qsa16-performance-avx-49215961666-1](Archives/github-actions-artifact-16718173826.zip) | current | 9 |
| [qsa16-fuzz-49215961666-1](Archives/github-actions-artifact-16718173815.zip) | current | 66 |
| [qsa16-native-clang-avx-49215961666-1](Archives/github-actions-artifact-16718019984.zip) | current | 21 |
