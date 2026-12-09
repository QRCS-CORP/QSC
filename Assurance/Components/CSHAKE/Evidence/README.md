# QSA-01C CSHAKE implementation assurance

Source `9f152147ba5cec62b443753dad9df3e1886da880`; GCC 14.2.0, Linux x86-64 scalar.

All registered qualification targets completed successfully. Scope: cSHAKE128/256, QSC cSHAKE512 extension; customization, block continuation and documented direct-state update.

| Discipline | Result |
|---|---|
| Functional and sanitizer | 18228 passing case executions; 9 named groups per build |
| Selected functions | 8/8 |
| Selected lines | 132/132 |
| Raw branches | 119/174 |
| Dudect | 6/6 targets; no detected timing difference |
| CBMC | 6/6 target contracts verified |
| BINSEC | 6/6 targets verified |

All verification controls qualified. Separate executable identities and fixed-public-length contracts are retained in the evidence records. See [consolidated qualification](../../KECCAK/Evidence/README.md), [acceptance register](../../KECCAK/Evidence/manifest.json) and [coverage disposition](coverage-disposition.json).

## Accepted primary evidence

- [primary](https://github.com/QRCS-CORP/QSC/actions/runs/48238516033/artifacts/16252837627)
- [timing](https://github.com/QRCS-CORP/QSC/actions/runs/48245814717/artifacts/16256486346)
- [cbmc](https://github.com/QRCS-CORP/QSC/actions/runs/48245814801/artifacts/16255189205)
- [binsec](https://github.com/QRCS-CORP/QSC/actions/runs/48390004826/artifacts/16334271240)

Publication approval pending.
