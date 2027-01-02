# Design claims, protocol results and dependencies

[QSC assurance](../README.md) · [Design register](../../Assurance/Common/Reports/DesignProtocolReview/design-evidence-register.json) · [Lean 4 design proofs](../Lean4/README.md)

**All 289 claim identifiers and statements in the reviewed catalogue matched their component records.** QRCS located each of the 1,140 distinct supporting test identifiers. A reviewer can follow a published property to the evidence for that property and identify which conditions must hold before another component can rely on it.

The review compared the wording and identity of each claim with its supporting design record. Agreement establishes what the author assessed and where the evidence resides.

The original 289 claims and 88 dependency relationships belong to the reviewed snapshot. The current catalogue records 291 claims and 92 relationships. The later Lean statements have their own identifiers.

## What each group of claims covers

| Scope | Claims | Property categories | Distinct supporting test IDs | How to interpret the evidence |
|---|---:|---:|---:|---|
| [RCS](../Components/RCS.md), [CSX](../Components/CSX.md), [SCB](../Components/SCB.md) and [QMAC](../Components/QMAC.md) | 19 | 10 | 114 | The design records compare the RCS and CSX papers with the implemented profiles, describe the SCB resource model and state the assumptions behind QMAC authentication. |
| [X.509](../Components/X509.md) and [encoding](../Components/Encoding.md) | 7 | 4 | 32 | Reference results, abstract models, bounded C checks and selected instruction reviews address distinct parsing, validation and handling properties. |
| [TLS 1.3](../Components/TLS13.md) | 5 | 5 | 186 | The protocol records cover functional behaviour, interoperability, instrumentation, code coverage and source identity. |

These groups illustrate how to interpret the register. A supporting test can inform several claims. For instance, a certificate parser can correctly read a field while the question of whether a chain satisfies a particular trust policy remains a separate validation decision. Use the property and scope recorded for the claim when interpreting its test references.

## When a result carries over

The reviewed library register describes **88 dependency relationships**. Each records a property and the condition under which the dependent component can rely on it.

- Of 81 component dependency entries, 75 used fields that allowed a direct comparison. All 75 agreed with the library register.
- Six used a different field layout. Their original terms are available for case-by-case interpretation.
- The library register also includes relationships defined at integration level. Apply the conditions to the actual profile, caller contract and configuration.

The [status comparison](../../Assurance/Common/Reports/DesignProtocolReview/claim-status-reconciliation.json) records ten entropy and generator claims whose library labels were aligned with the component decisions. Seven remained under review and three had verified execution within scope. Their statements, evidence and technical decisions were unchanged.

## Basis of the review

QSA-C07 used the [33-subject snapshot at bd8e99f](https://github.com/QRCS-CORP/QSC/commit/bd8e99f4e5d3d2d54d6627703fbd957e20d68a99). QRCS verified 54 design and register documents and 234 distinct supporting files against their Git identities. Sixteen files served both purposes, giving **272 distinct files**. The five design documents included the QSA-16 design basis.

The [later catalogue](StatusReconciliation.md) contains 291 claims and 92 dependency relationships. The comparison above retains the exact population originally reviewed. The [Lean 4 reports](../Lean4/README.md) separately identify the mathematical statements checked for the four QRCS constructions and the assumptions used in their security bounds.

[Claim register](../../Assurance/claims.json) · [Dependency map](../../Assurance/dependency-map.json) · [Test index](../../Assurance/index.json) · [Original review](../../Assurance/Common/Reports/DesignProtocolReview/README.md) · [Checksums](../../Assurance/Common/Reports/DesignProtocolReview/SHA256SUMS)
