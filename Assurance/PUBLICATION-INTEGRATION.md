# Historical repository integration records

The [current catalogue](README.md) lists 34 subjects. The procedures below describe earlier delivery packages. To inspect the published evidence, use the [source and outcome guide](../Assurance-Reports/Reviews/StatusReconciliation.md) and the [existing checksum list](SHA256SUMS). No archive overlay is needed to read the current results.

These instructions and counts describe the original integration stages. The [current qualification status](qualification-status.json) and [evidence lifecycle report](Common/Reports/StatusReconciliation/README.md) identify the present catalogue and archive disposition.

Extract the catalogue, AES primary evidence and Keccak primary evidence ZIPs over the existing QSC repository root. They contain disjoint paths under `Assurance/`. Preserve the existing runner, component and extension paths and workflow files; no destructive migration is included. Add the following link to the existing repository README alongside documentation links:

```markdown
[Cryptographic Assurance and Verification Evidence](Assurance/README.md)
```

The root and component README files provide the single publication hierarchy. Do not delete historical revisions needed for immutable reproduction links. For GitHub publication, retain large artifacts as versioned release assets if desired and reconcile the links and manifests before moving them. The complete local package includes the original bytes; the compact catalogue alone intentionally does not include all binary archive members. Publication approval is separate from this delivery.

## RCS integration, December 12, 2026

The [RCS component](Components/RCS/README.md) is integrated from [`f12f377271481e325e2c2d1a5511e1a521400442`](https://github.com/QRCS-CORP/QSC/commit/f12f377271481e325e2c2d1a5511e1a521400442). Original source and assurance revisions, 60 primary archives, 45 stable identifiers, 446 indexed executions and the component registers remain traceable. The catalogue records scoped results; final design and exhaustive semantic acceptance remain held. At the original integration stage, 232 primary-delivery paths were absent. Their identities are enumerated with their expected hashes in [legacy-primary-delivery.SHA256SUMS](legacy-primary-delivery.SHA256SUMS), separately from the repository-present [SHA256SUMS](SHA256SUMS). Their prior entries and historical manifest are preserved. Subsequent restoration reconciled 207 Keccak paths; the remaining 25 original AES ZIPs have independently matched hosted artifact metadata and are tracked in the [current archive retention register](Common/Reports/StatusReconciliation/aes-archive-retention.json).

## Elliptic curve integration, December 17, 2026

The [prime-field elliptic curve](Components/ECC-P/README.md) and [Edwards/Montgomery](Components/ECC-Edwards/README.md) components are integrated from the source-pinned [QSA-10A/B assurance branch](https://github.com/QRCS-CORP/QSC/tree/b4ba88df0b212149768d5cada3d843fe79a83869). The shared archive register reconciles 43 original and historical archive digests and 3,070 internal manifest entries. Native and selected analysis execution evidence is integrated; complete-call formal and binary noninterference acceptance is held. The separately retained original primary archives are referenced by digest and run identity; no production code or active workflow is changed by this publication.
