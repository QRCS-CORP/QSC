# Technical assessment: certificate and encoding lifecycle

An X.509 certificate associates an identity with a public key. Reading its fields, checking a signature and deciding whether to trust it are separate operations. The result depends on the trust inputs and policy used in the checks. A deployment supplies its own trust anchors.

[Read the X509 assessment](../../../../Assurance-Reports/Components/X509.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L1046)

The qualification scope is the pinned QSC Encoding and X.509 implementation, exercised using fixed synthetic/public fixtures. Encoder and parser correctness, certificate-policy processing, ownership and storage disposal are distinct assurance properties.

The joint native matrices and supplemental fixtures record passing named groups. Linux ASan/UBSan and gcov observations apply to the exercised configurations. Selected optimized GCC x86-64 erasure and disposal routines retain explicit clearing behavior in the inspected release binary; this is machine-code inspection, not a whole-call formal noninterference result. Two bounded production-C contracts were verified with qualified controls; separate abstract finite-domain models establish reference properties only.

The security assessment is positive for the recorded contracts and native profiles. Complete policy, canonicality, fuzzing, API coverage, optimized secret-flow, and configuration-matched dependency and protocol acceptance remain held. No blanket memory-safety, unconditional constant-time or comprehensive path-validation assurance claim is made.

[Component report](../README.md) · [Results](../Results/results.json) · [Coverage](../Results/coverage.json) · [Primary archive register](../Results/artifacts.json) · [Master catalogue](../../../README.md)
