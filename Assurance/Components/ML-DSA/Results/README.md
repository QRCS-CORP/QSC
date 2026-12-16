# ML-DSA Qualification Results

Source: c7a37bcfe3c845ebdf039fd6ba23dde72f5b5aa7. Qualification review remains open.

The [native qualification](https://github.com/QRCS-CORP/QSC/actions/runs/49879216902), [independent reference](https://github.com/QRCS-CORP/QSC/actions/runs/49879569631) and [implementation analysis](https://github.com/QRCS-CORP/QSC/actions/runs/49880084853) campaigns execute on the pinned source. Collected evidence includes 22 verified archives, 1,569 internal manifest entries, 672 passing native named groups and 11,928 native case executions. Both independent reference jobs passed, 210 newly generated distinct public cases across the three parameter sets, including deterministic and hedged signing. Two CBMC targets and four Dudect targets passed in the scoped scalar polynomial representation model. The AVX2 public fixture campaign completed 10,000 fuzzer invocations and all three performance groups. GCC analyzer logs contain zero warnings.

## Implementation observation

GCC ARM64 UBSan reports signed multiplication overflow in the NEON Montgomery implementation at `dilithium_fqmul_arm`. The low-order product is intentionally modular; explicit unsigned arithmetic is the proposed remediation, subject to owner review and native verification. No production source changes are included.

[Machine-readable results register](results.json). The remaining executions and the semantic binary and dependency review must be resolved before final acceptance. The scoped codec properties do not establish full signing leakage resistance.
