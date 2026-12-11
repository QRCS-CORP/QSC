# Keccak-family assurance (QSA-01E)

[Assurance overview](../../README.md) · [Original archive index](Results/Primary/QSA-01E/archive-index.json) · [Original acceptance manifest](Results/Primary/QSA-01E/summary/manifest.json)

QSC uses a shared Keccak-f[1600] permutation for SHA-3, SHAKE, cSHAKE and KMAC/KMACXOF. The consolidated archive records acceptance of the registered scalar campaign at the exact source revision below. Individual pages expose construction-specific methods, results and primary evidence.

**Source:** [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880)

| Component | Case executions | Timing | CBMC | BINSEC | Selected lines |
|---|---:|---:|---:|---:|---:|
| [SHA-3 and Keccak-f[1600]](../SHA3/README.md) | 534 | 4 | 4 | 2 | 2477/2480 |
| [SHAKE extendable-output functions](../SHAKE/README.md) | 4,704 | 7 | 7 | 7 | 285/286 |
| [cSHAKE customizable extendable-output functions](../CSHAKE/README.md) | 18,228 | 6 | 6 | 6 | 132/132 |
| [KMAC and KMACXOF message authentication](../KMAC/README.md) | 11,092 | 8 | 8 | 8 | 336/339 |

The archived campaign records 34,558 case executions, 59 named groups per build, 25 timing targets, 25 CBMC targets and 23 BINSEC targets, excluding verification controls where applicable. These counts have distinct units.

## Primary archive and reproduction

The original QSA-01E archive is preserved in its original member layout under `Results/Primary/QSA-01E/`. It contains original campaign ZIPs, raw logs, result records, exact reproduction snapshots, timing traces and binaries. Its complete original SHA-256 manifest has been verified. To preserve GitHub-compatible file sizes, this delivery splits the consolidated archive into its original members without modifying those member contents.

[Original manifest](Results/Primary/QSA-01E/SHA256SUMS) · [Original claims](Results/Primary/QSA-01E/claims.json) · [Archive index](Results/Primary/QSA-01E/archive-index.json)

The archive identifies GCC 14.2.0, Linux x86-64 scalar as its accepted scope. Publication approval remains separate.
