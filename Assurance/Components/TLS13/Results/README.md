# TLS 1.3 results

All 184 native cases passed on each of ten profiles. Seven additional exchanges with OpenSSL passed, bringing the total to 1,847 case executions. Publication acceptance covers the tested roles and negotiated configurations. Other peers, trust policies and deployments retain their own requirements.

[Read the TLS13 assessment](../../../../Assurance-Reports/Components/TLS13.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L1073)

The 186 stable records represent 184 native regression cases and two independent interoperability role definitions. The aggregate suite label is excluded from case counts. Individual native records retain the original suite identifier.

## Execution register

| Job | Profile | Outcome | Cases |
|---|---|---|---:|
| [156083742321](https://github.com/QRCS-CORP/QSC/actions/runs/50584200981/job/156083742321) | regression (ubuntu-latest) | pass | 184 |
| [156083743001](https://github.com/QRCS-CORP/QSC/actions/runs/50584200981/job/156083743001) | regression (windows-latest) | pass | 184 |
| [156088570897](https://github.com/QRCS-CORP/QSC/actions/runs/50585771862/job/156088570897) | regression (gcc-coverage-diagnostics) | pass | 184 |
| [156088571104](https://github.com/QRCS-CORP/QSC/actions/runs/50585771862/job/156088571104) | regression (msvc-baseline) | pass | 184 |
| [156088571109](https://github.com/QRCS-CORP/QSC/actions/runs/50585771862/job/156088571109) | regression (clang-asan-ubsan) | pass | 184 |
| [156088571121](https://github.com/QRCS-CORP/QSC/actions/runs/50585771862/job/156088571121) | regression (gcc-baseline) | pass | 184 |
| [156362729879](https://github.com/QRCS-CORP/QSC/actions/runs/50673515991/job/156362729879) | openssl-loopback | pass | 1 |
| [156367117017](https://github.com/QRCS-CORP/QSC/actions/runs/50674908957/job/156367117017) | interop (client, chacha-x25519) | pass | 1 |
| [156367117178](https://github.com/QRCS-CORP/QSC/actions/runs/50674908957/job/156367117178) | interop (server, aes256-p384) | pass | 1 |
| [156367117241](https://github.com/QRCS-CORP/QSC/actions/runs/50674908957/job/156367117241) | interop (client, aes128-p256) | pass | 1 |
| [156367117247](https://github.com/QRCS-CORP/QSC/actions/runs/50674908957/job/156367117247) | interop (client, aes256-p384) | pass | 1 |
| [156367117254](https://github.com/QRCS-CORP/QSC/actions/runs/50674908957/job/156367117254) | interop (server, aes128-p256) | pass | 1 |
| [156367117256](https://github.com/QRCS-CORP/QSC/actions/runs/50674908957/job/156367117256) | interop (server, chacha-x25519) | pass | 1 |
| [156371557324](https://github.com/QRCS-CORP/QSC/actions/runs/50676315611/job/156371557324) | residual (msvc-avx512) | unsupported runner cpu | 0 |
| [156371557519](https://github.com/QRCS-CORP/QSC/actions/runs/50676315611/job/156371557519) | residual (gcc-avx2) | pass | 184 |
| [156371557609](https://github.com/QRCS-CORP/QSC/actions/runs/50676315611/job/156371557609) | residual (clang-tsan) | pass | 184 |
| [156371557625](https://github.com/QRCS-CORP/QSC/actions/runs/50676315611/job/156371557625) | residual (msvc-avx2) | pass | 184 |
| [156371557687](https://github.com/QRCS-CORP/QSC/actions/runs/50676315611/job/156371557687) | residual (macos-clang-baseline) | pass | 184 |
| [156371557706](https://github.com/QRCS-CORP/QSC/actions/runs/50676315611/job/156371557706) | residual (gcc-avx512) | unsupported runner cpu | 0 |
| [156328232929](https://github.com/QRCS-CORP/QSC/actions/runs/50662510000/job/156328232929) | Initial interop harness compile | harness build failure | 0 |

## Native regression test index

Each case passed in all ten executed functional profiles.

| Test identifier | Native identifier | Test | Passes |
|---|---|---|---:|
| [QSA-TLS13-FUNC-06-01-001](Tests/QSA-TLS13-FUNC-06-01-001.json) | 06.01.001 | TLS Stage 1 codec primitive round-trip test. | 10/10 |
| [QSA-TLS13-FUNC-06-01-002](Tests/QSA-TLS13-FUNC-06-01-002.json) | 06.01.002 | TLS Stage 1 codec vector helper test. | 10/10 |
| [QSA-TLS13-FUNC-06-01-003](Tests/QSA-TLS13-FUNC-06-01-003.json) | 06.01.003 | TLS Stage 1 codec bounds and invalid-input test. | 10/10 |
| [QSA-TLS13-FUNC-06-02-001](Tests/QSA-TLS13-FUNC-06-02-001.json) | 06.02.001 | TLS Stage 2 certificate round-trip test. | 10/10 |
| [QSA-TLS13-FUNC-06-02-002](Tests/QSA-TLS13-FUNC-06-02-002.json) | 06.02.002 | TLS Stage 2 malformed certificate test. | 10/10 |
| [QSA-TLS13-FUNC-06-02-003](Tests/QSA-TLS13-FUNC-06-02-003.json) | 06.02.003 | TLS Stage 2 certificate request round-trip test. | 10/10 |
| [QSA-TLS13-FUNC-06-03-001](Tests/QSA-TLS13-FUNC-06-03-001.json) | 06.03.001 | TLS Stage 3 key update end-to-end test. | 10/10 |
| [QSA-TLS13-FUNC-06-04-001](Tests/QSA-TLS13-FUNC-06-04-001.json) | 06.04.001 | TLS Stage 4 enumeration equivalence test. | 10/10 |
| [QSA-TLS13-FUNC-06-05-001](Tests/QSA-TLS13-FUNC-06-05-001.json) | 06.05.001 | TLS Stage 5 subsystem application data round-trip test. | 10/10 |
| [QSA-TLS13-FUNC-06-05-002](Tests/QSA-TLS13-FUNC-06-05-002.json) | 06.05.002 | TLS Stage 5 malformed ClientHello rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-05-003](Tests/QSA-TLS13-FUNC-06-05-003.json) | 06.05.003 | TLS Stage 5 tampered Finished rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-06-001](Tests/QSA-TLS13-FUNC-06-06-001.json) | 06.06.001 | TLS Stage 6 session resumption test. | 10/10 |
| [QSA-TLS13-FUNC-06-07-001](Tests/QSA-TLS13-FUNC-06-07-001.json) | 06.07.001 | TLS Stage 7 HelloRetryRequest handshake test. | 10/10 |
| [QSA-TLS13-FUNC-06-08-001](Tests/QSA-TLS13-FUNC-06-08-001.json) | 06.08.001 | TLS Stage 8 fixed-vector RFC 8448 derivation test. | 10/10 |
| [QSA-TLS13-FUNC-06-09-001](Tests/QSA-TLS13-FUNC-06-09-001.json) | 06.09.001 | TLS Stage 9 SPKI Ed25519 mapping test. | 10/10 |
| [QSA-TLS13-FUNC-06-09-002](Tests/QSA-TLS13-FUNC-06-09-002.json) | 06.09.002 | TLS Stage 9 SPKI ECDSA P-256 mapping test. | 10/10 |
| [QSA-TLS13-FUNC-06-09-003](Tests/QSA-TLS13-FUNC-06-09-003.json) | 06.09.003 | TLS Stage 9 SPKI ECDSA P-384 mapping test. | 10/10 |
| [QSA-TLS13-FUNC-06-09-004](Tests/QSA-TLS13-FUNC-06-09-004.json) | 06.09.004 | TLS Stage 9 SPKI ML-DSA mapping test. | 10/10 |
| [QSA-TLS13-FUNC-06-09-005](Tests/QSA-TLS13-FUNC-06-09-005.json) | 06.09.005 | TLS Stage 9 unsupported scheme mapping test. | 10/10 |
| [QSA-TLS13-FUNC-06-09-006](Tests/QSA-TLS13-FUNC-06-09-006.json) | 06.09.006 | TLS Stage 9 X.509 state initialization test. | 10/10 |
| [QSA-TLS13-FUNC-06-09-007](Tests/QSA-TLS13-FUNC-06-09-007.json) | 06.09.007 | TLS Stage 9 invalid DER rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-10-001](Tests/QSA-TLS13-FUNC-06-10-001.json) | 06.10.001 | TLS Stage 10 0-RTT RFC 8448 vector test. | 10/10 |
| [QSA-TLS13-FUNC-06-10-002](Tests/QSA-TLS13-FUNC-06-10-002.json) | 06.10.002 | TLS Stage 10 early exporter derivation test. | 10/10 |
| [QSA-TLS13-FUNC-06-10-003](Tests/QSA-TLS13-FUNC-06-10-003.json) | 06.10.003 | TLS Stage 10 early_data extension round-trip test. | 10/10 |
| [QSA-TLS13-FUNC-06-11-001](Tests/QSA-TLS13-FUNC-06-11-001.json) | 06.11.001 | TLS Stage 11 ECDSA DER basic round-trip test. | 10/10 |
| [QSA-TLS13-FUNC-06-11-002](Tests/QSA-TLS13-FUNC-06-11-002.json) | 06.11.002 | TLS Stage 11 ECDSA DER high-bit prefix test. | 10/10 |
| [QSA-TLS13-FUNC-06-11-003](Tests/QSA-TLS13-FUNC-06-11-003.json) | 06.11.003 | TLS Stage 11 ECDSA DER malformed input test. | 10/10 |
| [QSA-TLS13-FUNC-06-11-004](Tests/QSA-TLS13-FUNC-06-11-004.json) | 06.11.004 | TLS Stage 11 ECDSA DER non-canonical INTEGER rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-11-005](Tests/QSA-TLS13-FUNC-06-11-005.json) | 06.11.005 | TLS Stage 11 ECDSA DER non-minimal length rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-11-006](Tests/QSA-TLS13-FUNC-06-11-006.json) | 06.11.006 | TLS Stage 11 ECDSA signer DER interoperability test. | 10/10 |
| [QSA-TLS13-FUNC-06-12-001](Tests/QSA-TLS13-FUNC-06-12-001.json) | 06.12.001 | TLS Stage 12 ECDSA signer sign and verify test. | 10/10 |
| [QSA-TLS13-FUNC-06-12-002](Tests/QSA-TLS13-FUNC-06-12-002.json) | 06.12.002 | TLS Stage 12 ECDSA signer tamper rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-12-003](Tests/QSA-TLS13-FUNC-06-12-003.json) | 06.12.003 | TLS Stage 12 ECDSA signer wrong scheme rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-13-001](Tests/QSA-TLS13-FUNC-06-13-001.json) | 06.13.001 | TLS Stage 13 secp256r1 round-trip test. | 10/10 |
| [QSA-TLS13-FUNC-06-14-001](Tests/QSA-TLS13-FUNC-06-14-001.json) | 06.14.001 | TLS Stage 14 end-to-end handshake test. | 10/10 |
| [QSA-TLS13-FUNC-06-15-001](Tests/QSA-TLS13-FUNC-06-15-001.json) | 06.15.001 | TLS Stage 15 trust-store integration test. | 10/10 |
| [QSA-TLS13-FUNC-06-16-001](Tests/QSA-TLS13-FUNC-06-16-001.json) | 06.16.001 | TLS Stage 16 pre-shared-key codec test. | 10/10 |
| [QSA-TLS13-FUNC-06-17-001](Tests/QSA-TLS13-FUNC-06-17-001.json) | 06.17.001 | TLS Stage 17 multi-suite end-to-end test. | 10/10 |
| [QSA-TLS13-FUNC-06-18-001](Tests/QSA-TLS13-FUNC-06-18-001.json) | 06.18.001 | TLS Stage 18 1-RTT resumption and 0-RTT rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-19-001](Tests/QSA-TLS13-FUNC-06-19-001.json) | 06.19.001 | TLS Stage 19 socket wrapper context policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-19-002](Tests/QSA-TLS13-FUNC-06-19-002.json) | 06.19.002 | TLS Stage 19 socket wrapper options, ticket, and logging test. | 10/10 |
| [QSA-TLS13-FUNC-06-19-003](Tests/QSA-TLS13-FUNC-06-19-003.json) | 06.19.003 | TLS Stage 19 socket wrapper peer, X.509 isolation, and server-control test. | 10/10 |
| [QSA-TLS13-FUNC-06-20-001](Tests/QSA-TLS13-FUNC-06-20-001.json) | 06.20.001 | TLS Stage 20 ALPN socket context policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-20-002](Tests/QSA-TLS13-FUNC-06-20-002.json) | 06.20.002 | TLS Stage 20 ALPN extension codec roundtrip test. | 10/10 |
| [QSA-TLS13-FUNC-06-20-003](Tests/QSA-TLS13-FUNC-06-20-003.json) | 06.20.003 | TLS Stage 20 ALPN extension negative decode test. | 10/10 |
| [QSA-TLS13-FUNC-06-20-004](Tests/QSA-TLS13-FUNC-06-20-004.json) | 06.20.004 | TLS Stage 20 ALPN extension selection test. | 10/10 |
| [QSA-TLS13-FUNC-06-20-005](Tests/QSA-TLS13-FUNC-06-20-005.json) | 06.20.005 | TLS Stage 20 ALPN selected protocol accessor test. | 10/10 |
| [QSA-TLS13-FUNC-06-21-001](Tests/QSA-TLS13-FUNC-06-21-001.json) | 06.21.001 | TLS Stage 21 SNI extension codec roundtrip test. | 10/10 |
| [QSA-TLS13-FUNC-06-21-002](Tests/QSA-TLS13-FUNC-06-21-002.json) | 06.21.002 | TLS Stage 21 SNI extension negative decode test. | 10/10 |
| [QSA-TLS13-FUNC-06-21-003](Tests/QSA-TLS13-FUNC-06-21-003.json) | 06.21.003 | TLS Stage 21 SNI server identity policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-21-004](Tests/QSA-TLS13-FUNC-06-21-004.json) | 06.21.004 | TLS Stage 21 SNI server identity capacity test. | 10/10 |
| [QSA-TLS13-FUNC-06-21-005](Tests/QSA-TLS13-FUNC-06-21-005.json) | 06.21.005 | TLS Stage 21 SNI multi-certificate matching test. | 10/10 |
| [QSA-TLS13-FUNC-06-22-001](Tests/QSA-TLS13-FUNC-06-22-001.json) | 06.22.001 | TLS Stage 22 mTLS server configuration policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-22-002](Tests/QSA-TLS13-FUNC-06-22-002.json) | 06.22.002 | TLS Stage 22 mTLS authorization accept callback test. | 10/10 |
| [QSA-TLS13-FUNC-06-22-003](Tests/QSA-TLS13-FUNC-06-22-003.json) | 06.22.003 | TLS Stage 22 mTLS authorization reject callback test. | 10/10 |
| [QSA-TLS13-FUNC-06-22-004](Tests/QSA-TLS13-FUNC-06-22-004.json) | 06.22.004 | TLS Stage 22 mTLS validation failure test. | 10/10 |
| [QSA-TLS13-FUNC-06-22-005](Tests/QSA-TLS13-FUNC-06-22-005.json) | 06.22.005 | TLS Stage 22 mTLS no-callback policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-22-006](Tests/QSA-TLS13-FUNC-06-22-006.json) | 06.22.006 | TLS Stage 22 mTLS socket context authorization test. | 10/10 |
| [QSA-TLS13-FUNC-06-23-001](Tests/QSA-TLS13-FUNC-06-23-001.json) | 06.23.001 | TLS Stage 23 negotiated accessors initial-state test. | 10/10 |
| [QSA-TLS13-FUNC-06-23-002](Tests/QSA-TLS13-FUNC-06-23-002.json) | 06.23.002 | TLS Stage 23 client negotiated-parameter inspection test. | 10/10 |
| [QSA-TLS13-FUNC-06-23-003](Tests/QSA-TLS13-FUNC-06-23-003.json) | 06.23.003 | TLS Stage 23 server negotiated-parameter inspection test. | 10/10 |
| [QSA-TLS13-FUNC-06-23-004](Tests/QSA-TLS13-FUNC-06-23-004.json) | 06.23.004 | TLS Stage 23 peer-info copy inspection test. | 10/10 |
| [QSA-TLS13-FUNC-06-23-005](Tests/QSA-TLS13-FUNC-06-23-005.json) | 06.23.005 | TLS Stage 23 verification failure-result inspection test. | 10/10 |
| [QSA-TLS13-FUNC-06-23-006](Tests/QSA-TLS13-FUNC-06-23-006.json) | 06.23.006 | TLS Stage 23 selected ALPN inspection test. | 10/10 |
| [QSA-TLS13-FUNC-06-24-001](Tests/QSA-TLS13-FUNC-06-24-001.json) | 06.24.001 | TLS Stage 24 session ticket default policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-24-002](Tests/QSA-TLS13-FUNC-06-24-002.json) | 06.24.002 | TLS Stage 24 session ticket context policy setter test. | 10/10 |
| [QSA-TLS13-FUNC-06-24-003](Tests/QSA-TLS13-FUNC-06-24-003.json) | 06.24.003 | TLS Stage 24 session ticket context store and clear test. | 10/10 |
| [QSA-TLS13-FUNC-06-24-004](Tests/QSA-TLS13-FUNC-06-24-004.json) | 06.24.004 | TLS Stage 24 session ticket zero-lifetime rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-24-005](Tests/QSA-TLS13-FUNC-06-24-005.json) | 06.24.005 | TLS Stage 24 session ticket structural validation test. | 10/10 |
| [QSA-TLS13-FUNC-06-24-006](Tests/QSA-TLS13-FUNC-06-24-006.json) | 06.24.006 | TLS Stage 24 session ticket connection accessor test. | 10/10 |
| [QSA-TLS13-FUNC-06-24-007](Tests/QSA-TLS13-FUNC-06-24-007.json) | 06.24.007 | TLS Stage 24 session ticket codec policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-25-001](Tests/QSA-TLS13-FUNC-06-25-001.json) | 06.25.001 | TLS Stage 25 framed-message constants and header test. | 10/10 |
| [QSA-TLS13-FUNC-06-25-002](Tests/QSA-TLS13-FUNC-06-25-002.json) | 06.25.002 | TLS Stage 25 framed-message send input policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-25-003](Tests/QSA-TLS13-FUNC-06-25-003.json) | 06.25.003 | TLS Stage 25 framed-message receive input policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-25-004](Tests/QSA-TLS13-FUNC-06-25-004.json) | 06.25.004 | TLS Stage 25 framed-message unestablished connection rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-25-005](Tests/QSA-TLS13-FUNC-06-25-005.json) | 06.25.005 | TLS Stage 25 framed-message event logging test. | 10/10 |
| [QSA-TLS13-FUNC-06-26-001](Tests/QSA-TLS13-FUNC-06-26-001.json) | 06.26.001 | TLS Stage 26 AES-128-GCM record boundary, tag-rejection and plaintext-isolation tests. | 10/10 |
| [QSA-TLS13-FUNC-06-26-002](Tests/QSA-TLS13-FUNC-06-26-002.json) | 06.26.002 | TLS Stage 26 AES-256-GCM record boundary, tag-rejection and plaintext-isolation tests. | 10/10 |
| [QSA-TLS13-FUNC-06-26-003](Tests/QSA-TLS13-FUNC-06-26-003.json) | 06.26.003 | TLS Stage 26 ChaCha20-Poly1305 record boundary, tag-rejection and plaintext-isolation tests. | 10/10 |
| [QSA-TLS13-FUNC-06-26-004](Tests/QSA-TLS13-FUNC-06-26-004.json) | 06.26.004 | TLS Stage 26 plaintext record fragmentation span test. | 10/10 |
| [QSA-TLS13-FUNC-06-26-005](Tests/QSA-TLS13-FUNC-06-26-005.json) | 06.26.005 | TLS Stage 26 plaintext record coalescing test. | 10/10 |
| [QSA-TLS13-FUNC-06-26-006](Tests/QSA-TLS13-FUNC-06-26-006.json) | 06.26.006 | TLS Stage 26 plaintext record boundary test. | 10/10 |
| [QSA-TLS13-FUNC-06-26-007](Tests/QSA-TLS13-FUNC-06-26-007.json) | 06.26.007 | TLS Stage 26 malformed record length rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-26-008](Tests/QSA-TLS13-FUNC-06-26-008.json) | 06.26.008 | TLS Stage 26 protected record fragmentation test. | 10/10 |
| [QSA-TLS13-FUNC-06-26-009](Tests/QSA-TLS13-FUNC-06-26-009.json) | 06.26.009 | TLS Stage 26 protected record coalescing test. | 10/10 |
| [QSA-TLS13-FUNC-06-27-001](Tests/QSA-TLS13-FUNC-06-27-001.json) | 06.27.001 | TLS Stage 27 socket option default policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-27-002](Tests/QSA-TLS13-FUNC-06-27-002.json) | 06.27.002 | TLS Stage 27 socket context option policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-27-003](Tests/QSA-TLS13-FUNC-06-27-003.json) | 06.27.003 | TLS Stage 27 timeout boundary policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-27-004](Tests/QSA-TLS13-FUNC-06-27-004.json) | 06.27.004 | TLS Stage 27 socket buffer boundary policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-27-005](Tests/QSA-TLS13-FUNC-06-27-005.json) | 06.27.005 | TLS Stage 27 socket connection option policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-27-006](Tests/QSA-TLS13-FUNC-06-27-006.json) | 06.27.006 | TLS Stage 27 socket listener option policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-28-001](Tests/QSA-TLS13-FUNC-06-28-001.json) | 06.28.001 | TLS Stage 28 server initialization cleanup test. | 10/10 |
| [QSA-TLS13-FUNC-06-28-002](Tests/QSA-TLS13-FUNC-06-28-002.json) | 06.28.002 | TLS Stage 28 server max-client active rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-28-003](Tests/QSA-TLS13-FUNC-06-28-003.json) | 06.28.003 | TLS Stage 28 server stop cancellation handoff test. | 10/10 |
| [QSA-TLS13-FUNC-06-28-004](Tests/QSA-TLS13-FUNC-06-28-004.json) | 06.28.004 | TLS Stage 28 server stop started-marker cleanup test. | 10/10 |
| [QSA-TLS13-FUNC-06-28-005](Tests/QSA-TLS13-FUNC-06-28-005.json) | 06.28.005 | TLS Stage 28 listener close idempotent test. | 10/10 |
| [QSA-TLS13-FUNC-06-28-006](Tests/QSA-TLS13-FUNC-06-28-006.json) | 06.28.006 | TLS Stage 28 repeated stop policy test. | 10/10 |
| [QSA-TLS13-FUNC-06-28-007](Tests/QSA-TLS13-FUNC-06-28-007.json) | 06.28.007 | TLS Stage 28 concurrent accept-stop synchronization test. | 10/10 |
| [QSA-TLS13-FUNC-06-28-008](Tests/QSA-TLS13-FUNC-06-28-008.json) | 06.28.008 | TLS Stage 28 concurrent repeated-stop synchronization test. | 10/10 |
| [QSA-TLS13-FUNC-06-29-001](Tests/QSA-TLS13-FUNC-06-29-001.json) | 06.29.001 | TLS Stage 29 valid server leaf purpose test. | 10/10 |
| [QSA-TLS13-FUNC-06-29-002](Tests/QSA-TLS13-FUNC-06-29-002.json) | 06.29.002 | TLS Stage 29 leaf CA true rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-29-003](Tests/QSA-TLS13-FUNC-06-29-003.json) | 06.29.003 | TLS Stage 29 server EKU rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-29-004](Tests/QSA-TLS13-FUNC-06-29-004.json) | 06.29.004 | TLS Stage 29 client EKU rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-29-005](Tests/QSA-TLS13-FUNC-06-29-005.json) | 06.29.005 | TLS Stage 29 key-usage rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-29-006](Tests/QSA-TLS13-FUNC-06-29-006.json) | 06.29.006 | TLS Stage 29 hostname mismatch test. | 10/10 |
| [QSA-TLS13-FUNC-06-29-007](Tests/QSA-TLS13-FUNC-06-29-007.json) | 06.29.007 | TLS Stage 29 SAN precedence over common-name test. | 10/10 |
| [QSA-TLS13-FUNC-06-29-008](Tests/QSA-TLS13-FUNC-06-29-008.json) | 06.29.008 | TLS Stage 29 invalid-input rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-30-001](Tests/QSA-TLS13-FUNC-06-30-001.json) | 06.30.001 | TLS Stage 30 unfragmented post-handshake KeyUpdate test. | 10/10 |
| [QSA-TLS13-FUNC-06-30-002](Tests/QSA-TLS13-FUNC-06-30-002.json) | 06.30.002 | TLS Stage 30 fragmented post-handshake KeyUpdate test. | 10/10 |
| [QSA-TLS13-FUNC-06-30-003](Tests/QSA-TLS13-FUNC-06-30-003.json) | 06.30.003 | TLS Stage 30 NewSessionTicket dispatch test. | 10/10 |
| [QSA-TLS13-FUNC-06-30-004](Tests/QSA-TLS13-FUNC-06-30-004.json) | 06.30.004 | TLS Stage 30 fragmented NewSessionTicket dispatch test. | 10/10 |
| [QSA-TLS13-FUNC-06-30-005](Tests/QSA-TLS13-FUNC-06-30-005.json) | 06.30.005 | TLS Stage 30 disabled-resumption NewSessionTicket ignore test. | 10/10 |
| [QSA-TLS13-FUNC-06-30-006](Tests/QSA-TLS13-FUNC-06-30-006.json) | 06.30.006 | TLS Stage 30 unexpected post-handshake message rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-30-007](Tests/QSA-TLS13-FUNC-06-30-007.json) | 06.30.007 | TLS Stage 30 malformed post-handshake length rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-30-008](Tests/QSA-TLS13-FUNC-06-30-008.json) | 06.30.008 | TLS Stage 30 close-notify post-handshake interaction test. | 10/10 |
| [QSA-TLS13-FUNC-06-30-009](Tests/QSA-TLS13-FUNC-06-30-009.json) | 06.30.009 | TLS Stage 30 pending reciprocal KeyUpdate test. | 10/10 |
| [QSA-TLS13-FUNC-06-30-010](Tests/QSA-TLS13-FUNC-06-30-010.json) | 06.30.010 | TLS Stage 30 application-buffer retry test. | 10/10 |
| [QSA-TLS13-FUNC-06-31-001](Tests/QSA-TLS13-FUNC-06-31-001.json) | 06.31.001 | TLS Stage 31 CertificateRequest signature_algorithms requirement test. | 10/10 |
| [QSA-TLS13-FUNC-06-31-002](Tests/QSA-TLS13-FUNC-06-31-002.json) | 06.31.002 | TLS Stage 31 CertificateRequest request-context rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-31-003](Tests/QSA-TLS13-FUNC-06-31-003.json) | 06.31.003 | TLS Stage 31 required empty client Certificate rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-31-004](Tests/QSA-TLS13-FUNC-06-31-004.json) | 06.31.004 | TLS Stage 31 required mutual-TLS handshake test. | 10/10 |
| [QSA-TLS13-FUNC-06-31-005](Tests/QSA-TLS13-FUNC-06-31-005.json) | 06.31.005 | TLS Stage 31 Finished-not-client-identity-authentication test. | 10/10 |
| [QSA-TLS13-FUNC-06-31-006](Tests/QSA-TLS13-FUNC-06-31-006.json) | 06.31.006 | TLS Stage 31 optional empty client Certificate test. | 10/10 |
| [QSA-TLS13-FUNC-06-31-007](Tests/QSA-TLS13-FUNC-06-31-007.json) | 06.31.007 | TLS Stage 31 bad client CertificateVerify rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-31-008](Tests/QSA-TLS13-FUNC-06-31-008.json) | 06.31.008 | TLS Stage 31 client authorization rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-001](Tests/QSA-TLS13-FUNC-06-32-001.json) | 06.32.001 | TLS Stage 32 PSK-DHE resumption test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-002](Tests/QSA-TLS13-FUNC-06-32-002.json) | 06.32.002 | TLS Stage 32 same-KDF different-cipher-suite resumption test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-003](Tests/QSA-TLS13-FUNC-06-32-003.json) | 06.32.003 | TLS Stage 32 expired-ticket full-handshake fallback test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-004](Tests/QSA-TLS13-FUNC-06-32-004.json) | 06.32.004 | TLS Stage 32 SNI-bound ticket fallback test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-005](Tests/QSA-TLS13-FUNC-06-32-005.json) | 06.32.005 | TLS Stage 32 obfuscated ticket-age encoding test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-006](Tests/QSA-TLS13-FUNC-06-32-006.json) | 06.32.006 | TLS Stage 32 ticket-age skew freshness test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-007](Tests/QSA-TLS13-FUNC-06-32-007.json) | 06.32.007 | TLS Stage 32 bad selected-PSK binder fatality test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-008](Tests/QSA-TLS13-FUNC-06-32-008.json) | 06.32.008 | TLS Stage 32 unique ticket nonce test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-009](Tests/QSA-TLS13-FUNC-06-32-009.json) | 06.32.009 | TLS Stage 32 NewSessionTicket early-data extension codec test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-010](Tests/QSA-TLS13-FUNC-06-32-010.json) | 06.32.010 | TLS Stage 32 duplicate NewSessionTicket extension rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-011](Tests/QSA-TLS13-FUNC-06-32-011.json) | 06.32.011 | TLS Stage 32 zero-lifetime ticket discard test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-012](Tests/QSA-TLS13-FUNC-06-32-012.json) | 06.32.012 | TLS Stage 32 excessive ticket lifetime rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-013](Tests/QSA-TLS13-FUNC-06-32-013.json) | 06.32.013 | TLS Stage 32 socket ticket metadata validation test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-014](Tests/QSA-TLS13-FUNC-06-32-014.json) | 06.32.014 | TLS Stage 32 client 0-RTT configuration rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-015](Tests/QSA-TLS13-FUNC-06-32-015.json) | 06.32.015 | TLS Stage 32 server 0-RTT configuration rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-016](Tests/QSA-TLS13-FUNC-06-32-016.json) | 06.32.016 | TLS Stage 32 pre-handshake application-write rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-017](Tests/QSA-TLS13-FUNC-06-32-017.json) | 06.32.017 | TLS Stage 32 reserved server early-state isolation test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-018](Tests/QSA-TLS13-FUNC-06-32-018.json) | 06.32.018 | TLS Stage 32 engine-managed ticket early-data normalization test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-019](Tests/QSA-TLS13-FUNC-06-32-019.json) | 06.32.019 | TLS Stage 32 socket 0-RTT policy rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-32-020](Tests/QSA-TLS13-FUNC-06-32-020.json) | 06.32.020 | TLS Stage 32 emitted-ticket no-early-data test. | 10/10 |
| [QSA-TLS13-FUNC-06-33-001](Tests/QSA-TLS13-FUNC-06-33-001.json) | 06.33.001 | TLS Stage 33 RFC 9846 record wire-limit test. | 10/10 |
| [QSA-TLS13-FUNC-06-33-002](Tests/QSA-TLS13-FUNC-06-33-002.json) | 06.33.002 | TLS Stage 33 RFC 9846 plaintext record-constraint test. | 10/10 |
| [QSA-TLS13-FUNC-06-33-003](Tests/QSA-TLS13-FUNC-06-33-003.json) | 06.33.003 | TLS Stage 33 RFC 9846 TLSInnerPlaintext limit test. | 10/10 |
| [QSA-TLS13-FUNC-06-33-004](Tests/QSA-TLS13-FUNC-06-33-004.json) | 06.33.004 | TLS Stage 33 RFC 9846 record-overflow and alert mapping test. | 10/10 |
| [QSA-TLS13-FUNC-06-33-005](Tests/QSA-TLS13-FUNC-06-33-005.json) | 06.33.005 | TLS Stage 33 fresh ephemeral KeyShare test. | 10/10 |
| [QSA-TLS13-FUNC-06-34-001](Tests/QSA-TLS13-FUNC-06-34-001.json) | 06.34.001 | TLS Stage 34 RFC 10024 hybrid group round-trip test. | 10/10 |
| [QSA-TLS13-FUNC-06-34-002](Tests/QSA-TLS13-FUNC-06-34-002.json) | 06.34.002 | TLS Stage 34 RFC 10024 ML-KEM encapsulation-key check test. | 10/10 |
| [QSA-TLS13-FUNC-06-34-003](Tests/QSA-TLS13-FUNC-06-34-003.json) | 06.34.003 | TLS Stage 34 hybrid failure-path zeroization test. | 10/10 |
| [QSA-TLS13-FUNC-06-34-004](Tests/QSA-TLS13-FUNC-06-34-004.json) | 06.34.004 | TLS Stage 34 RFC 10024 server illegal_parameter mapping test. | 10/10 |
| [QSA-TLS13-FUNC-06-34-005](Tests/QSA-TLS13-FUNC-06-34-005.json) | 06.34.005 | TLS Stage 34 RFC 10024 client internal_error mapping test. | 10/10 |
| [QSA-TLS13-FUNC-06-35-001](Tests/QSA-TLS13-FUNC-06-35-001.json) | 06.35.001 | TLS Stage 35 cumulative handshake timeout status contract test. | 10/10 |
| [QSA-TLS13-FUNC-06-35-002](Tests/QSA-TLS13-FUNC-06-35-002.json) | 06.35.002 | TLS Stage 35 timed blocking I/O handshake completion test. | 10/10 |
| [QSA-TLS13-FUNC-06-35-003](Tests/QSA-TLS13-FUNC-06-35-003.json) | 06.35.003 | TLS Stage 35 slow-trickle cumulative handshake deadline test. | 10/10 |
| [QSA-TLS13-FUNC-06-36-001](Tests/QSA-TLS13-FUNC-06-36-001.json) | 06.36.001 | TLS Stage 36 ML-KEM/ML-DSA registered identifier and size test. | 10/10 |
| [QSA-TLS13-FUNC-06-36-002](Tests/QSA-TLS13-FUNC-06-36-002.json) | 06.36.002 | TLS Stage 36 standalone ML-KEM key-agreement test. | 10/10 |
| [QSA-TLS13-FUNC-06-36-003](Tests/QSA-TLS13-FUNC-06-36-003.json) | 06.36.003 | TLS Stage 36 standalone ML-KEM FIPS 203 encapsulation-key check test. | 10/10 |
| [QSA-TLS13-FUNC-06-36-004](Tests/QSA-TLS13-FUNC-06-36-004.json) | 06.36.004 | TLS Stage 36 FIPS 203 ML-KEM implicit-rejection test. | 10/10 |
| [QSA-TLS13-FUNC-06-36-005](Tests/QSA-TLS13-FUNC-06-36-005.json) | 06.36.005 | TLS Stage 36 FIPS 203 ML-KEM primitive input-check test. | 10/10 |
| [QSA-TLS13-FUNC-06-36-006](Tests/QSA-TLS13-FUNC-06-36-006.json) | 06.36.006 | TLS Stage 36 ML-DSA pure-signature empty-context test. | 10/10 |
| [QSA-TLS13-FUNC-06-36-007](Tests/QSA-TLS13-FUNC-06-36-007.json) | 06.36.007 | TLS Stage 36 RFC 9881 ML-DSA AlgorithmIdentifier test. | 10/10 |
| [QSA-TLS13-FUNC-06-37-001](Tests/QSA-TLS13-FUNC-06-37-001.json) | 06.37.001 | TLS Stage 37 group X25519 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-002](Tests/QSA-TLS13-FUNC-06-37-002.json) | 06.37.002 | TLS Stage 37 group X448 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-003](Tests/QSA-TLS13-FUNC-06-37-003.json) | 06.37.003 | TLS Stage 37 group P-256 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-004](Tests/QSA-TLS13-FUNC-06-37-004.json) | 06.37.004 | TLS Stage 37 group P-384 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-005](Tests/QSA-TLS13-FUNC-06-37-005.json) | 06.37.005 | TLS Stage 37 group P-521 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-006](Tests/QSA-TLS13-FUNC-06-37-006.json) | 06.37.006 | TLS Stage 37 group ML-KEM-512 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-007](Tests/QSA-TLS13-FUNC-06-37-007.json) | 06.37.007 | TLS Stage 37 group ML-KEM-768 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-008](Tests/QSA-TLS13-FUNC-06-37-008.json) | 06.37.008 | TLS Stage 37 group ML-KEM-1024 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-009](Tests/QSA-TLS13-FUNC-06-37-009.json) | 06.37.009 | TLS Stage 37 group X25519MLKEM768 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-010](Tests/QSA-TLS13-FUNC-06-37-010.json) | 06.37.010 | TLS Stage 37 group SecP256r1MLKEM768 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-011](Tests/QSA-TLS13-FUNC-06-37-011.json) | 06.37.011 | TLS Stage 37 group SecP384r1MLKEM1024 independent agreement. | 10/10 |
| [QSA-TLS13-FUNC-06-37-012](Tests/QSA-TLS13-FUNC-06-37-012.json) | 06.37.012 | TLS Stage 37 ECDSA P-256 sign, verify and tamper rejection. | 10/10 |
| [QSA-TLS13-FUNC-06-37-013](Tests/QSA-TLS13-FUNC-06-37-013.json) | 06.37.013 | TLS Stage 37 ECDSA P-384 sign, verify and tamper rejection. | 10/10 |
| [QSA-TLS13-FUNC-06-37-014](Tests/QSA-TLS13-FUNC-06-37-014.json) | 06.37.014 | TLS Stage 37 ECDSA P-521 sign, verify and tamper rejection. | 10/10 |
| [QSA-TLS13-FUNC-06-37-015](Tests/QSA-TLS13-FUNC-06-37-015.json) | 06.37.015 | TLS Stage 37 Ed25519 sign, verify and tamper rejection. | 10/10 |
| [QSA-TLS13-FUNC-06-37-016](Tests/QSA-TLS13-FUNC-06-37-016.json) | 06.37.016 | TLS Stage 37 Ed448 sign, verify and tamper rejection. | 10/10 |
| [QSA-TLS13-FUNC-06-37-017](Tests/QSA-TLS13-FUNC-06-37-017.json) | 06.37.017 | TLS Stage 37 ML-DSA-44 sign, verify and tamper rejection. | 10/10 |
| [QSA-TLS13-FUNC-06-37-018](Tests/QSA-TLS13-FUNC-06-37-018.json) | 06.37.018 | TLS Stage 37 ML-DSA-65 sign, verify and tamper rejection. | 10/10 |
| [QSA-TLS13-FUNC-06-37-019](Tests/QSA-TLS13-FUNC-06-37-019.json) | 06.37.019 | TLS Stage 37 ML-DSA-87 sign, verify and tamper rejection. | 10/10 |

## Independent interoperability

| Test identifier | Scope | Passes |
|---|---|---:|
| [QSA-12-INTEROP-001](Tests/QSA-12-INTEROP-001.json) | QSC client / OpenSSL peer: authenticated TLS 1.3 handshake and application exchange | 4/4 |
| [QSA-12-INTEROP-002](Tests/QSA-12-INTEROP-002.json) | QSC server / OpenSSL peer: authenticated TLS 1.3 handshake and application exchange | 3/3 |

[Results JSON](results.json) · [Artifacts and primary run links](artifacts.json) · [Coverage](coverage.json) · [Claims](claims.json) · [Applicability](applicability.json) · [Dependencies](dependency-map.json).
