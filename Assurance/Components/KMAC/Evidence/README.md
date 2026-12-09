# QSA-01D KMAC implementation assurance

Source `9f152147ba5cec62b443753dad9df3e1886da880`; GCC 14.2.0, Linux x86-64 scalar.

All registered qualification targets completed successfully. Scope: KMAC128/256 and KMACXOF128/256; QSC 512 extensions; fixed output, incremental, XOF and scalar x4/x8.

| Discipline | Result |
|---|---|
| Functional and sanitizer | 11092 passing case executions; 20 named groups per build |
| Selected functions | 19/19 |
| Selected lines | 336/339 |
| Raw branches | 385/732 |
| Dudect | 8/8 targets; no detected timing difference |
| CBMC | 8/8 target contracts verified |
| BINSEC | 8/8 targets verified |

All verification controls qualified. Separate executable identities and fixed-public-length contracts are retained in the evidence records. See [consolidated qualification](../../KECCAK/Evidence/README.md), [acceptance register](../../KECCAK/Evidence/manifest.json) and [coverage disposition](coverage-disposition.json).

## Accepted primary evidence

- [primary](https://github.com/QRCS-CORP/QSC/actions/runs/48250534775/artifacts/16258364340)
- [timing](https://github.com/QRCS-CORP/QSC/actions/runs/48359785477/artifacts/16310539393)
- [cbmc](https://github.com/QRCS-CORP/QSC/actions/runs/48359784872/artifacts/16310573957)
- [binsec-initial](https://github.com/QRCS-CORP/QSC/actions/runs/48359993737/artifacts/16312526391)
- [binsec-final](https://github.com/QRCS-CORP/QSC/actions/runs/48389969906/artifacts/16329042188)

Publication approval pending.
