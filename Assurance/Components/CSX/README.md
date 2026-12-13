# CSX cryptographic assurance | QSA-05A

**Status: consolidated qualification campaign submitted; acceptance pending execution and analytical review.**

CSX-512 is QRCS's original 1024-bit ChaCha-derived ARX cipher stream with 512-bit input key and tag, 128-bit counter, 20 default or 40 extended rounds, cSHAKE-512-derived cipher/MAC material and full-round KMAC-512 authentication. Original design and research: John G. Underhill.

[Source baseline](https://github.com/QRCS-CORP/QSC/commit/023889ab3573c1be6fb4bb340aa5bbe59f4fa407). Governing work package QSA-05A applies the [common technical assessment requirement](../../Common/Technical-Security-Assessment.md).

## Qualification scope

The campaign includes frozen chained vectors, independent word-oriented reference comparisons, scalar and accelerated implementations, state and counter contracts, memory and undefined-behaviour instrumentation, static analysis, coverage, Dudect timing, CBMC, selected BINSEC verification, fuzzing, concurrency, performance, inverse-core checks, exact integer obligations and empirical diffusion measurements.

The source describes a reversible ARX mixing core before feed-forward, a 128-bit counter allocation contract, and distinct cipher/MAC extraction ranges. The full construction retains KMAC state and requires agreed associated-data and chunk framing. The effective customization name is the first 14 bytes (zero padded), not all 48 bytes; counter-domain separation must use the effective name. Non-final plaintext must be quarantined. The design argument will distinguish pre-feed-forward invertibility, diffusion measurements, conditional PRF/security assumptions, and the full stateful composition. The design job retains the exact historical paper and specification as source-pinned review inputs.

## Qualification infrastructure

- [Campaign configuration](Configurations/campaign.json)
- [Independent reference](References/reference.py)
- [Functional and platform runner](Runners/qualify.py)
- [Dudect timing runner](Runners/timing.py)
- [CBMC](Configurations/cbmc.json) and [BINSEC](Configurations/binsec.json)
- [Dynamic qualification](Runners/dynamic.py) and [performance](Runners/performance.py)
- [Mathematical model](Design/Proofs/model.py)
- [Consolidated workflow](../../../.github/workflows/assurance-csx.yml)

No outcomes are asserted before artifact review. The final publication will include a positive evidence-led technical security assessment where supported, separate design claims, retained primary artifacts and integrity registers. Final acceptance remains pending.
