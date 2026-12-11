# Repository integration

Extract the catalogue, AES primary evidence and Keccak primary evidence ZIPs over the existing QSC repository root. They contain disjoint paths under `Assurance/`. Preserve the existing runner, component and extension paths and workflow files; no destructive migration is included. Add the following link to the existing repository README alongside documentation links:

```markdown
[Cryptographic Assurance and Verification Evidence](Assurance/README.md)
```

The root and component README files provide the single publication hierarchy. Do not delete historical revisions needed for immutable reproduction links. For GitHub publication, retain large artifacts as versioned release assets if desired and reconcile the links and manifests before moving them. The complete local package includes the original bytes; the compact catalogue alone intentionally does not include all binary archive members. Publication approval is separate from this delivery.
