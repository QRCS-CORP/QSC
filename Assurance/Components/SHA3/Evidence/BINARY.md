# QSA-01A compiled-code verification

## Assessed binaries

The retained GCC 14.2.0 scalar -O2 component executable has SHA-256 `e42bb2ee38450cc8199fae4082abe787b81abd19e9c213d20eb4f09949bb4012`. Its complete instruction inventory is retained in [run 48154865281](https://github.com/QRCS-CORP/QSC/actions/runs/48154865281/artifacts/16210709607), with the original executable and disassembly in [run 48152572844](https://github.com/QRCS-CORP/QSC/actions/runs/48152572844/artifacts/16211017859).

| Symbol | Control-flow inspection |
|---|---|
| qsc_keccak_permute_p1600c | Public pointer, maximum-round and even-round validation; direct jump to compiler-generated body |
| qsc_keccak_permute | Equivalent public validation and direct dispatch |
| qsc_keccak_permute_p1600c.part.0 | Initial round-count test, fixed round progression and loop comparison |
| qsc_keccak_permute_p1600u | Public pointer guard, unrolled computation and return |
| qsc_keccak_dispose | Public pointer guard, two 200-byte erasure calls, position cleared |
| qsc_memutils_secure_erase | Public pointer/length checks and bytewise zero stores through the public end address |

The compact-body loop comparison is at 0x2049, with branch at 0x204e. The unrolled pointer guard is at 0x3eb4, with branch at 0x3eb7. The disposal calls at 0x22f2 and 0x2303 retain the two 200-byte erasures, followed by the position store at 0x2308. The erasure loop retains the explicit zero byte store at 0xe747.

This inspection covers the retained binary's identified control transfers and observable disposal operations. Relational verification provides the separate, exhaustive control-flow and memory-address analysis within the defined fixed-round model, using its own executable identity.

## Relational verification

BINSEC 0.11.3, UNISIM architecture decoder 0.0.14 and Z3 completed the two fixed-round permutation checks with a symbolic 1,600-bit secret state. The positive control produced a control-flow counterexample and the negative control verified securely. Both target checks returned secure, with completed exploration and retained statistics.

- [Formal binary results, scripts, statistics, executable and full disassembly](https://github.com/QRCS-CORP/QSC/actions/runs/48189395819/artifacts/16231803361)
- [Verification scope and reproduction](../FORMAL.md)

The control-flow inspection and relational results are recorded separately in the evidence manifest and claim register to preserve their respective binary identities.
