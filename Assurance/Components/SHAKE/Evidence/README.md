# QSA-01B SHAKE implementation assurance

Source `9f152147ba5cec62b443753dad9df3e1886da880`; GCC 14.2.0, Linux x86-64 scalar.

All registered qualification targets completed successfully. Scope: SHAKE128/256, QSC SHAKE512 extension; one-shot, block, incremental and scalar x4/x8.

| Discipline | Result |
|---|---|
| Functional and sanitizer | 4704 passing case executions; 18 named groups per build |
| Selected functions | 14/14 |
| Selected lines | 285/286 |
| Raw branches | 246/428 |
| Dudect | 7/7 targets; no detected timing difference |
| CBMC | 7/7 target contracts verified |
| BINSEC | 7/7 targets verified |

All verification controls qualified. Separate executable identities and fixed-public-length contracts are retained in the evidence records. See [consolidated qualification](../../KECCAK/Evidence/README.md), [acceptance register](../../KECCAK/Evidence/manifest.json) and [coverage disposition](coverage-disposition.json).

## Accepted primary evidence

- [primary](https://github.com/QRCS-CORP/QSC/actions/runs/48213855678/artifacts/16240094863)
- [timing](https://github.com/QRCS-CORP/QSC/actions/runs/48217035010/artifacts/16243433255)
- [cbmc](https://github.com/QRCS-CORP/QSC/actions/runs/48217034889/artifacts/16242169735)
- [binsec-initial](https://github.com/QRCS-CORP/QSC/actions/runs/48233239644/artifacts/16252340850)
- [binsec-final](https://github.com/QRCS-CORP/QSC/actions/runs/48390102440/artifacts/16327832766)

Publication approval pending.
