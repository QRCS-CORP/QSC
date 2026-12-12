# Repository integration

Extract the catalogue, AES primary evidence and Keccak primary evidence ZIPs over the existing QSC repository root. They contain disjoint paths under `Assurance/`. Preserve the existing runner, component and extension paths and workflow files; no destructive migration is included. Add the following link to the existing repository README alongside documentation links:

```markdown
[Cryptographic Assurance and Verification Evidence](Assurance/README.md)
```

The root and component README files provide the single publication hierarchy. Do not delete historical revisions needed for immutable reproduction links. For GitHub publication, retain large artifacts as versioned release assets if desired and reconcile the links and manifests before moving them. The complete local package includes the original bytes; the compact catalogue alone intentionally does not include all binary archive members. Publication approval is separate from this delivery.

## RCS integration, December 12, 2026

The [RCS component](Components/RCS/README.md) is integrated from [`f12f377271481e325e2c2d1a5511e1a521400442`](https://github.com/QRCS-CORP/QSC/commit/f12f377271481e325e2c2d1a5511e1a521400442). Original source and assurance revisions, 60 primary archives, 45 stable identifiers, 446 indexed executions and the component registers remain traceable. The catalogue records scoped results; final design and exhaustive semantic acceptance remain held. The original central package's 232 absent primary-delivery paths are enumerated with their expected hashes in [legacy-primary-delivery.SHA256SUMS](legacy-primary-delivery.SHA256SUMS), separately from the repository-present [SHA256SUMS](SHA256SUMS). Their prior entries and historical manifest are preserved. Do not regenerate or rerun qualification to restore those files.
