# Encoding qualification test index

All 70 original and 63 regression group executions passed. The two sets retain their own revisions. Successful decoding alone gives no authority to the contents. Certificate validation and application policy have their own evidence.

[Read the Encoding assessment](../../../../Assurance-Reports/Components/Encoding.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L1019)

[Component report](../README.md) · [Master catalogue](../../../README.md) · [Shared primary archive register](../../X509/Results/artifacts.json) · [Results](results.json)

| Stable test identifier | Method and settings | Recorded outcome |
|---|---|---|
| [QSA-11A-BASE64-001](Tests/QSA-11A-BASE64-001.json) | Fixed encoding/decoding regression; checked valid representation and round-trip correspondence. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-BER-001](Tests/QSA-11A-BER-001.json) | Basic Encoding Rules regression for supported ASN.1 representation. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-CBMC-001](Tests/QSA-11A-CBMC-001.json) | Production-bound Base64 size contract for public lengths 0–64; CBMC unwind 12. | 5,059/5,059 successful properties; verified |
| [QSA-11A-DER-001](Tests/QSA-11A-DER-001.json) | Distinguished Encoding Rules regression and canonical representation checks. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-DER-FIXTURE-001](Tests/QSA-11A-DER-FIXTURE-001.json) | Fixed valid synthetic DER decode. | 5/5 lifecycle profiles passed |
| [QSA-11A-HEX-001](Tests/QSA-11A-HEX-001.json) | Fixed hexadecimal codec regression and byte correspondence. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-MODEL-001](Tests/QSA-11A-MODEL-001.json) | Abstract finite-domain capacity relation; not bound to production C. | 18,513 cases passed (abstract) |
| [QSA-11A-OID-001](Tests/QSA-11A-OID-001.json) | Registry mapping regression across 73 recorded entries. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-OPENSSL-001](Tests/QSA-11A-OPENSSL-001.json) | Independent OpenSSL-enabled codec correspondence; not executed on Windows or macOS native baseline. | 7/7 native; 7/7 regression profiles passed |
| [QSA-11A-PEM-001](Tests/QSA-11A-PEM-001.json) | PEM text encoding and decoding regression. | 9/9 native; 8/8 regression profiles passed |
| [QSA-11A-PUBLIC-BASE64-001](Tests/QSA-11A-PUBLIC-BASE64-001.json) | 64 fixed valid public byte-sequence round trips per GCC build. | 3/3 fixed profiles passed |
| [QSA-11A-PUBLIC-HEX-001](Tests/QSA-11A-PUBLIC-HEX-001.json) | 64 fixed valid public byte-sequence round trips per GCC build. | 3/3 fixed profiles passed |
| [QSA-11A-REFERENCE-001](Tests/QSA-11A-REFERENCE-001.json) | Reference regression on fixed representations. | 9/9 native; 8/8 regression profiles passed |

Each JSON record identifies the executed configuration, archive and directly retained receipt. Paths in machine-readable records are relative to Assurance/. Counts are profile/group observations, not unique assertions.
