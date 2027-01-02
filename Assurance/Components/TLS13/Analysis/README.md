# TLS 1.3 technical assessment

TLS 1.3 lets a client and server agree on a protected connection. The review checked both the decisions made during the handshake and what each peer received after sending application data. Publication acceptance covers the tested roles and negotiated configurations. Other peers, trust policies and deployments retain their own requirements.

[Read the TLS13 assessment](../../../../Assurance-Reports/Components/TLS13.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L1073)

## Source and execution scope

All 355 entries in the production source directory matched the qualified baseline and the current master snapshot [`05ca9fa8ac6eec1c81525eddfb14c794e1694f7c`](https://github.com/QRCS-CORP/QSC/commit/05ca9fa8ac6eec1c81525eddfb14c794e1694f7c). The five successful execution revisions are recorded separately from that production identity. The native suite produced identical case sets across ten profiles; independent positive interoperability covered both roles using OpenSSL 3.5.5 on Linux. No new test execution is represented by the publication integration.

## Implementation qualification

The measured profile matrix spans GCC, MSVC, Clang and AppleClang; baseline and AVX2 profiles were executed. The supplemental GCC coverage/diagnostic and Clang sanitizer profiles passed the complete native case suite. The residual Clang TSan profile also passed with no reported TSan diagnostic. TLS-specific compiler diagnostics in the reviewed supplemental profiles were zero; shared-library diagnostics remained outside the TLS-specific count. These observations do not constitute a formal static proof or global absence-of-defects claim.

GCC coverage for 20 TLS implementation C files was 7,373/9,624 lines (76.61%), 4,778/6,065 branches executed (78.78%) and 2,816/6,065 branch outcomes taken (46.43%). Counts are reconstructed from rounded per-file gcov percentages and denominators; they describe the executed profile rather than exhaustive path verification.

## Independent interoperability

The independent positive loopback campaign established authenticated TLS 1.3 and application exchange for the three selected suite/group/signature profiles in both QSC roles. The corrected baseline repeated one profile. This evidence does not extend to every negotiation combination or deployment environment.

## Dependency reconciliation

The QSA-12-06 review matched 223 selected source/header files over 17 upstream groups. Matching source identity supports reconciliation, not unconditional inheritance of all upstream claims or build-specific properties. The [dependency register](../Results/dependency-map.json) records the compared revisions and conditions; the original upstream acceptance states are unchanged.

## Analytical disposition

The executed functional, interoperability and instrumentation results support scoped publication. Two AVX-512 profiles were not executed because runner CPU eligibility was not established. Standalone bounded verification, formal protocol-model evidence, dedicated robustness and complete coverage-path disposition remain held. No standalone TLS-specific binary/timing result or unrestricted protocol-security proof is asserted.

[Applicability](../Results/applicability.json) · [Claims](../Results/claims.json) · [Primary evidence](../Results/artifacts.json) · [Results](../Results/results.json).
