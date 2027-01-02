# QSA-02 primary evidence and test index

The three digest variants matched independent values at 28 message lengths. The wider family completed 39 shared jobs. The 39 jobs also contain HMAC, HKDF and PBMAC1 work. Each component report identifies the part relevant to its own interface.

[Read the SHA2 assessment](../../../../Assurance-Reports/Components/SHA2.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L353)

[Family report](../README.md) · [Analysis](../Analysis/README.md) · [Results](results.json) · [Claims](claims.json) · [Applicability](applicability.json) · [Artifact register](artifacts.json) · [Coverage](coverage.json) · [Timing](timing.json) · [Formal](formal.json) · [Performance](performance.json)

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46); qualification: [2c9b2675cf4bda95942c7d296d8a065b7629ae8c](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c); [Actions run](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140).

| Measure | Recorded outcome |
|---|---:|
| jobs | 39 |
| primary archives | 39 |
| github digest matches | 39 |
| internal manifest entries verified | 922 |
| implementation profiles | 17 |
| release and sanitizer builds | 34 |
| release sanitizer named groups | 442 |
| coverage named groups | 104 |
| gcc static profiles | 8 |
| static warnings | 0 |
| timing target executions | 16 |
| timing target observations | 16,796,304 |
| maximum target absolute t | 3.452866 |
| cbmc target executions | 5 |
| cbmc successful target properties | 33,636 |
| binsec target executions | 3 |
| fuzz executions | 100,000 |
| performance profiles | 8 |
| performance measurement sets | 96 |
| release binary identities | 17 |
| instruction byte rows | 268,961 |
| instruction bytes | 1,092,326 |
| comparison erasure leaf rows | 1,512 |
| stable test ids | 52 |
| indexed execution records | 741 |

Counts distinguish target executions, controls, repeated profiles and property checks. Original machine-readable results are retained per artifact in Executions; the archive register identifies exact primary members and full SHA-256 digests. The preflight ZIP has no internal manifest; its GitHub digest and all member hashes are retained. The original SHA-NI infrastructure interruption is superseded by the passing targeted retry, as documented in [retention inventory](retention-inventory.json).

## Individual records

| Test ID | Discipline | Indexed observations |
|---|---|---:|
| [QSA-HKDF-CBMC-001](Tests/QSA-HKDF-CBMC-001.json) | cbmc | 1 |
| [QSA-HKDF-FUNC-256](Tests/QSA-HKDF-FUNC-256.json) | functional | 42 |
| [QSA-HKDF-FUNC-384](Tests/QSA-HKDF-FUNC-384.json) | functional | 42 |
| [QSA-HKDF-FUNC-512](Tests/QSA-HKDF-FUNC-512.json) | functional | 42 |
| [QSA-HMAC-BINSEC-256](Tests/QSA-HMAC-BINSEC-256.json) | binsec | 1 |
| [QSA-HMAC-CBMC-256](Tests/QSA-HMAC-CBMC-256.json) | cbmc | 1 |
| [QSA-HMAC-CBMC-384](Tests/QSA-HMAC-CBMC-384.json) | cbmc | 1 |
| [QSA-HMAC-CBMC-512](Tests/QSA-HMAC-CBMC-512.json) | cbmc | 1 |
| [QSA-HMAC-FUNC-256](Tests/QSA-HMAC-FUNC-256.json) | functional | 42 |
| [QSA-HMAC-FUNC-384](Tests/QSA-HMAC-FUNC-384.json) | functional | 42 |
| [QSA-HMAC-FUNC-512](Tests/QSA-HMAC-FUNC-512.json) | functional | 42 |
| [QSA-PBMAC1-CBMC-001](Tests/QSA-PBMAC1-CBMC-001.json) | cbmc | 1 |
| [QSA-PBMAC1-FUNC-256](Tests/QSA-PBMAC1-FUNC-256.json) | functional | 42 |
| [QSA-PBMAC1-FUNC-384](Tests/QSA-PBMAC1-FUNC-384.json) | functional | 42 |
| [QSA-PBMAC1-FUNC-512](Tests/QSA-PBMAC1-FUNC-512.json) | functional | 42 |
| [QSA-SHA2-BINARY-001](Tests/QSA-SHA2-BINARY-001.json) | binary | 17 |
| [QSA-SHA2-BINSEC-256](Tests/QSA-SHA2-BINSEC-256.json) | binsec | 1 |
| [QSA-SHA2-BINSEC-512](Tests/QSA-SHA2-BINSEC-512.json) | binsec | 1 |
| [QSA-SHA2-BINSEC-CONTROL-001](Tests/QSA-SHA2-BINSEC-CONTROL-001.json) | binsec | 3 |
| [QSA-SHA2-BINSEC-CONTROL-002](Tests/QSA-SHA2-BINSEC-CONTROL-002.json) | binsec | 3 |
| [QSA-SHA2-CBMC-CONTROL-001](Tests/QSA-SHA2-CBMC-CONTROL-001.json) | cbmc | 5 |
| [QSA-SHA2-CBMC-CONTROL-002](Tests/QSA-SHA2-CBMC-CONTROL-002.json) | cbmc | 5 |
| [QSA-SHA2-COV-001](Tests/QSA-SHA2-COV-001.json) | coverage | 16 |
| [QSA-SHA2-CT-0](Tests/QSA-SHA2-CT-0.json) | timing | 4 |
| [QSA-SHA2-CT-1](Tests/QSA-SHA2-CT-1.json) | timing | 4 |
| [QSA-SHA2-CT-2](Tests/QSA-SHA2-CT-2.json) | timing | 2 |
| [QSA-SHA2-CT-3](Tests/QSA-SHA2-CT-3.json) | timing | 2 |
| [QSA-SHA2-CT-4](Tests/QSA-SHA2-CT-4.json) | timing | 2 |
| [QSA-SHA2-CT-5](Tests/QSA-SHA2-CT-5.json) | timing | 2 |
| [QSA-SHA2-CT-6](Tests/QSA-SHA2-CT-6.json) | timing | 2 |
| [QSA-SHA2-CT-7](Tests/QSA-SHA2-CT-7.json) | timing | 2 |
| [QSA-SHA2-CT-8](Tests/QSA-SHA2-CT-8.json) | timing | 2 |
| [QSA-SHA2-CT-9](Tests/QSA-SHA2-CT-9.json) | timing | 2 |
| [QSA-SHA2-FUNC-256](Tests/QSA-SHA2-FUNC-256.json) | functional | 42 |
| [QSA-SHA2-FUNC-384](Tests/QSA-SHA2-FUNC-384.json) | functional | 42 |
| [QSA-SHA2-FUNC-512](Tests/QSA-SHA2-FUNC-512.json) | functional | 42 |
| [QSA-SHA2-FUZZ-001](Tests/QSA-SHA2-FUZZ-001.json) | fuzz | 1 |
| [QSA-SHA2-KAT-001](Tests/QSA-SHA2-KAT-001.json) | functional | 42 |
| [QSA-SHA2-PERF-DIGEST-256](Tests/QSA-SHA2-PERF-DIGEST-256.json) | performance | 8 |
| [QSA-SHA2-PERF-DIGEST-384](Tests/QSA-SHA2-PERF-DIGEST-384.json) | performance | 8 |
| [QSA-SHA2-PERF-DIGEST-512](Tests/QSA-SHA2-PERF-DIGEST-512.json) | performance | 8 |
| [QSA-SHA2-PERF-HKDF-256](Tests/QSA-SHA2-PERF-HKDF-256.json) | performance | 8 |
| [QSA-SHA2-PERF-HKDF-384](Tests/QSA-SHA2-PERF-HKDF-384.json) | performance | 8 |
| [QSA-SHA2-PERF-HKDF-512](Tests/QSA-SHA2-PERF-HKDF-512.json) | performance | 8 |
| [QSA-SHA2-PERF-HMAC-256](Tests/QSA-SHA2-PERF-HMAC-256.json) | performance | 8 |
| [QSA-SHA2-PERF-HMAC-384](Tests/QSA-SHA2-PERF-HMAC-384.json) | performance | 8 |
| [QSA-SHA2-PERF-HMAC-512](Tests/QSA-SHA2-PERF-HMAC-512.json) | performance | 8 |
| [QSA-SHA2-PERF-PBMAC1-256](Tests/QSA-SHA2-PERF-PBMAC1-256.json) | performance | 8 |
| [QSA-SHA2-PERF-PBMAC1-384](Tests/QSA-SHA2-PERF-PBMAC1-384.json) | performance | 8 |
| [QSA-SHA2-PERF-PBMAC1-512](Tests/QSA-SHA2-PERF-PBMAC1-512.json) | performance | 8 |
| [QSA-SHA2-PREFLIGHT-001](Tests/QSA-SHA2-PREFLIGHT-001.json) | preflight | 1 |
| [QSA-SHA2-STATIC-001](Tests/QSA-SHA2-STATIC-001.json) | static | 16 |

## Original retained archives

| Original archive | Digest | Entries checked |
|---|---|---:|
| [qsa02-binsec-QSA-HMAC-BINSEC-256-49221157140-1](Archives/github-actions-artifact-16720494380.zip) | 57d0dfa34d01… | 40 |
| [qsa02-binsec-QSA-SHA2-BINSEC-256-49221157140-1](Archives/github-actions-artifact-16720797772.zip) | 2868728cfca8… | 40 |
| [qsa02-binsec-QSA-SHA2-BINSEC-512-49221157140-1](Archives/github-actions-artifact-16721049126.zip) | 215042d47b58… | 40 |
| [qsa02-cbmc-QSA-HKDF-CBMC-001-49221157140-1](Archives/github-actions-artifact-16720528803.zip) | a0b667d9e981… | 17 |
| [qsa02-cbmc-QSA-HMAC-CBMC-256-49221157140-1](Archives/github-actions-artifact-16721510904.zip) | 13a56a08ba42… | 17 |
| [qsa02-cbmc-QSA-HMAC-CBMC-384-49221157140-1](Archives/github-actions-artifact-16720084088.zip) | fb8b0b65d3f4… | 17 |
| [qsa02-cbmc-QSA-HMAC-CBMC-512-49221157140-1](Archives/github-actions-artifact-16721540224.zip) | 19ecf9fdb495… | 17 |
| [qsa02-cbmc-QSA-PBMAC1-CBMC-001-49221157140-1](Archives/github-actions-artifact-16720019269.zip) | c202c1a8e944… | 17 |
| [qsa02-clang-arm-scalar-core-49221157140-1](Archives/github-actions-artifact-16721371276.zip) | 5502bc795406… | 15 |
| [qsa02-clang-arm256-core-49221157140-1](Archives/github-actions-artifact-16720614573.zip) | 967a7dd5098d… | 15 |
| [qsa02-clang-arm512-core-49221157140-1](Archives/github-actions-artifact-16719979705.zip) | ea9b0c6ed3e6… | 15 |
| [qsa02-clang-avx2-core-49221157140-1](Archives/github-actions-artifact-16721605114.zip) | f171e3a6e49d… | 15 |
| [qsa02-clang-avx2-shani-core-49221157140-1](Archives/github-actions-artifact-16720764361.zip) | 277802915de0… | 15 |
| [qsa02-clang-avx512-core-49221157140-1](Archives/github-actions-artifact-16721048215.zip) | 52010344cbf2… | 15 |
| [qsa02-clang-scalar-core-49221157140-1](Archives/github-actions-artifact-16721206483.zip) | 3ce88fc98eb1… | 15 |
| [qsa02-clang-shani-core-49221157140-1](Archives/github-actions-artifact-16720901982.zip) | 2f0e19632175… | 15 |
| [qsa02-fuzz-core-49221157140-1](Archives/github-actions-artifact-16719819896.zip) | 4d5053467fa7… | 157 |
| [qsa02-gcc-arm-scalar-core-49221157140-1](Archives/github-actions-artifact-16721665855.zip) | 71fa4e515e93… | 36 |
| [qsa02-gcc-arm256-core-49221157140-1](Archives/github-actions-artifact-16721376708.zip) | 888f772d3fd5… | 36 |
| [qsa02-gcc-arm512-core-49221157140-1](Archives/github-actions-artifact-16721261820.zip) | 0638781a6ba7… | 36 |
| [qsa02-gcc-avx2-core-49221157140-1](Archives/github-actions-artifact-16721232119.zip) | 0a87fe7c5c7d… | 36 |
| [qsa02-gcc-avx2-shani-core-49221157140-2](Archives/github-actions-artifact-16796731233.zip) | d9f84011852f… | 36 |
| [qsa02-gcc-avx512-core-49221157140-1](Archives/github-actions-artifact-16721505682.zip) | e9018afa0b50… | 36 |
| [qsa02-gcc-scalar-core-49221157140-1](Archives/github-actions-artifact-16721585989.zip) | c93732a9ceda… | 36 |
| [qsa02-gcc-shani-core-49221157140-1](Archives/github-actions-artifact-16720528871.zip) | 4a88ecded4fb… | 36 |
| [qsa02-msvc-scalar-core-49221157140-1](Archives/github-actions-artifact-16720537726.zip) | eb89dbdb3faf… | 24 |
| [qsa02-performance-arm-scalar-49221157140-1](Archives/github-actions-artifact-16720309582.zip) | 3dc32a3fc65b… | 7 |
| [qsa02-performance-arm256-49221157140-1](Archives/github-actions-artifact-16720942427.zip) | 009416f54888… | 7 |
| [qsa02-performance-arm512-49221157140-1](Archives/github-actions-artifact-16719739977.zip) | 30516e9b055b… | 7 |
| [qsa02-performance-avx2-49221157140-1](Archives/github-actions-artifact-16721650525.zip) | 6afc761bad7f… | 7 |
| [qsa02-performance-avx2-shani-49221157140-1](Archives/github-actions-artifact-16720303914.zip) | 2383fcfa9ba9… | 7 |
| [qsa02-performance-avx512-49221157140-1](Archives/github-actions-artifact-16721575743.zip) | d62046d677c8… | 7 |
| [qsa02-performance-scalar-49221157140-1](Archives/github-actions-artifact-16721092785.zip) | d99691dbb491… | 7 |
| [qsa02-performance-shani-49221157140-1](Archives/github-actions-artifact-16721650735.zip) | 3cc8168fa85c… | 7 |
| [qsa02-preflight-49221157140-1](Archives/github-actions-artifact-16720368159.zip) | af8785a48e3a… | 0 |
| [qsa02-timing-clang-hmac-49221157140-1](Archives/github-actions-artifact-16720573075.zip) | e4fb3a0354d6… | 16 |
| [qsa02-timing-clang-kdf-49221157140-1](Archives/github-actions-artifact-16721176057.zip) | 59b0fe2a8723… | 20 |
| [qsa02-timing-gcc-hmac-49221157140-1](Archives/github-actions-artifact-16720787134.zip) | 0247e41e33f2… | 16 |
| [qsa02-timing-gcc-kdf-49221157140-1](Archives/github-actions-artifact-16721330772.zip) | 31f04ee0bfa9… | 20 |
