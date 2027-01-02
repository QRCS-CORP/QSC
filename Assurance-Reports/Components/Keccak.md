# Keccak, SHA-3, SHAKE, cSHAKE and KMAC

[QSC assurance](../README.md) · [Source measurements](../../Assurance/Components/Keccak/README.md) · [Lean 4 specifications](../Lean4/Primitives.md)

**All 2,419 group executions passed across 18 hosted compiler and platform profiles.** The tests checked how the four constructions share a permutation while producing different kinds of output. For example, SHAKE must continue its output stream correctly after a partial read. Fixed-length KMAC must incorporate the requested tag length into its input.

QSC uses one permutation for several different operations. SHA-3 produces a fixed-length digest, SHAKE supplies an output stream, cSHAKE adds customization and KMAC uses a secret key to authenticate a message.

[Qualification decision](../Reviews/StatusReconciliation.md#hashing-derivation-and-randomness) · Accepted for the recorded construction and platform scope.

## 1. Qualification scope

The four constructions share a 24-round permutation over 25 lanes of 64 bits each. The profiles include compact and unrolled implementations, supported parallel calls, Linux on x86-64 and ARM64 and Windows on x86-64. The individual reports distinguish the standardized profiles from the QSC extensions.

| Evidence | Source | What it covers |
|---|---|---|
| [Scalar analysis](../../Assurance/Components/Keccak/Results/Primary/QSA-01E/archive-index.json) | [9f152147](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880) | Reference calculations, timing, bounded C and selected binary checks |
| [Core run](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) | [867b83da](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf) | 1,357 hosted group executions |
| [Additional platforms](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891) | [e75a1af6](https://github.com/QRCS-CORP/QSC/commit/e75a1af6fd2ec58b138da176a0e74cfd1d051b4e) | 1,062 further hosted group executions, including native platform and library checks |

## 2. How the review evaluated the implementation

Independent calculations checked digest, output stream, customization and tag bytes. Splitting input and continuing output exposed state transitions at block boundaries. The hosted builds ran 59 groups in each of 41 combinations of profile and execution mode. Release builds accounted for 1,062 groups, sanitizer builds for 1,062 and coverage builds for 295. The accepted sanitizer runs reported no diagnostics.

## 3. Recorded results

| Construction | What the checks establish | Earlier scalar cases | Passing hosted groups |
|---|---|---:|---:|
| [SHA-3](SHA3.md) | Permutation agreement and fixed-length digests | 534 | 492 |
| [SHAKE](SHAKE.md) | Absorption, output continuation and supported parallel lanes | 4,704 | 738 |
| [cSHAKE](CSHAKE.md) | Name and customization encoding, state transitions and output | 18,228 | 369 |
| [KMAC and KMACXOF](KMAC.md) | Key framing, fixed-length authentication and extendable output | 11,092 | 820 |
| **Family total** | **Each column counts a different unit** | **34,558** | **2,419** |

All six GCC builds reached every compiled function. Line coverage ranged from 99.79% to 99.80%. Branch coverage ranged from 56.56% to 59.45%. A line can run while one of its possible outcomes remains unobserved. Each build has its own denominator.

The scalar timing evaluation recorded 24,994,500 observations on 25 targets. The largest final absolute Welch t statistic was 3.730848 against a threshold of 10. CBMC reported 123,990 successful property checks across 25 targets. BINSEC verified 23 selected binary targets.

## 4. Final technical security assessment

The evidence supports the tested reference outputs, streaming contracts and configured implementation choices across the 18 profiles. The scalar analysis gives additional confidence in the specific source and compiled paths it examined. Accelerated paths require their own timing measurements for an equivalent timing claim. Unexecuted branches and wider program properties remain outside the measured coverage.

The [shared design proofs](../Lean4/Primitives.md) establish the byte and state relationships used in the [four construction models](../Lean4/Integration.md). Reliance on these functions for a numerical security estimate also requires the assumptions identified in the [quantitative framework](../Lean4/Quantitative.md).

## 5. Evidence and reproducibility

[Core results](../../Assurance/Components/Keccak/Results/Supplemental/README.md) · [Platform report](../../Assurance/Components/Keccak/Results/Supplemental/PlatformQualification.md) · [Execution register](../../Assurance/Components/Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) · [Platform record](../../Assurance/Components/Keccak/Results/Supplemental/platform-qualification.json) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Integrity manifest](../../Assurance/SHA256SUMS)
