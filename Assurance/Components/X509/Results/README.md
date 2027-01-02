# X509 qualification test index

All 90 original and 80 regression group executions passed. The selected cases exercised certificate processing and the configured trust policy. The result depends on the trust inputs and policy used in the checks. A deployment supplies its own trust anchors.

[Read the X509 assessment](../../../../Assurance-Reports/Components/X509.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L1046)

[Component report](../README.md) · [Master catalogue](../../../README.md) · [Shared primary archive register](artifacts.json) · [Results](results.json)

| Stable test identifier | Method and settings | Recorded outcome |
|---|---|---|
| [QSA-11-CBMC-CONTROL-001](Tests/QSA-11-CBMC-CONTROL-001.json) | Expected counterexample verifies detection of an intentionally false control assertion. | 5,058/5,059 successful properties; control qualified |
| [QSA-11-CBMC-CONTROL-002](Tests/QSA-11-CBMC-CONTROL-002.json) | Expected verification qualifies the bounded solver configuration. | 5,059/5,059 successful properties; control qualified |
| [QSA-11B-CBMC-001](Tests/QSA-11B-CBMC-001.json) | Production-bound allocated 8-byte storage-erasure contract; CBMC unwind 12. | 5,059/5,059 successful properties; verified |
| [QSA-11B-CLEANUP-001](Tests/QSA-11B-CLEANUP-001.json) | Initialized synthetic PKCS #12 bundle cleanup postcondition. | 3/3 cleanup profiles passed |
| [QSA-11B-CORE-001](Tests/QSA-11B-CORE-001.json) | Core certificate regression and format handling. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-CRL-001](Tests/QSA-11B-CRL-001.json) | Certificate revocation list regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-CSR-001](Tests/QSA-11B-CSR-001.json) | Certificate signing request regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-DER-LIFECYCLE-001](Tests/QSA-11B-DER-LIFECYCLE-001.json) | Synthetic key-format DER round trip. | 5/5 lifecycle profiles passed |
| [QSA-11B-ECDSA-001](Tests/QSA-11B-ECDSA-001.json) | Selected ECDSA digest handling regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-ENCODING-001](Tests/QSA-11B-ENCODING-001.json) | Selected certificate and key-format integration regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-ERASE-001](Tests/QSA-11B-ERASE-001.json) | Fixed synthetic storage erasure postcondition. | 3/3 cleanup profiles passed |
| [QSA-11B-INITIALIZE-001](Tests/QSA-11B-INITIALIZE-001.json) | Fixed synthetic key-storage initialization postcondition. | 3/3 fixed profiles passed |
| [QSA-11B-INTEROP-001](Tests/QSA-11B-INTEROP-001.json) | Fixed positive interoperability regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-MODEL-001](Tests/QSA-11B-MODEL-001.json) | Abstract initialized/owned/cleared finite-domain transitions; no production-C binding. | 4,374 transitions passed (abstract) |
| [QSA-11B-OWNERSHIP-001](Tests/QSA-11B-OWNERSHIP-001.json) | Owned synthetic bundle cleanup. | 5/5 lifecycle profiles passed |
| [QSA-11B-PEM-001](Tests/QSA-11B-PEM-001.json) | Certificate PEM representation regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-PEM-LIFECYCLE-001](Tests/QSA-11B-PEM-LIFECYCLE-001.json) | Synthetic key-format PEM round trip. | 5/5 lifecycle profiles passed |
| [QSA-11B-POLICY-001](Tests/QSA-11B-POLICY-001.json) | Selected certificate validation policy regression on synthetic fixtures. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-PQC-001](Tests/QSA-11B-PQC-001.json) | Selected P1/P3/P5 configurations, where recorded. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11B-SECURE-STORAGE-001](Tests/QSA-11B-SECURE-STORAGE-001.json) | Synthetic allocation, erasure and release lifecycle. | 5/5 lifecycle profiles passed |
| [QSA-11B-SLH-DSA-001](Tests/QSA-11B-SLH-DSA-001.json) | Selected SLH-DSA certificate interface regression. | 9/9 native; 8/8 regression profiles passed |

Each JSON record identifies the executed configuration, archive and directly retained receipt. Paths in machine-readable records are relative to Assurance/. Counts are profile/group observations, not unique assertions.
