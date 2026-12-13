# CSX cryptographic assurance | QSA-05A

**Status: qualification infrastructure in preparation; no results accepted.**

CSX-512 is QRCS's original 1024-bit ChaCha-derived ARX cipher stream, with 512-bit input key and tag, 128-bit counter, 20 default or 40 extended rounds, cSHAKE-512-derived cipher and MAC material, and full-round KMAC-512 authentication. Original design and research: John G. Underhill.

[Source baseline](https://github.com/QRCS-CORP/QSC/commit/023889ab3573c1be6fb4bb340aa5bbe59f4fa407). The work package QSA-05A applies the [technical assessment requirement](../../Common/Technical-Security-Assessment.md). Its effective customization name is the first 14 bytes, zero padded; counter allocation must be scoped to the effective derived-key domain. Finalized and non-finalized decryption have distinct release contracts. The design analysis will distinguish reversible ARX core properties from feed-forward pseudorandomness assumptions, diffusion experiments, and stateful composition.

[Independent reference](References/reference.py) · [Functional harness](Harness/csx_qualification.c) · [Qualification runner](Runners/qualify.py).

This preliminary record does not constitute a final assessment or publication acceptance.
