# QSA-03 AES family, accelerated core qualification

Source `9f152147ba5cec62b443753dad9df3e1886da880`; GCC 14.2.0 Linux x86-64 scalar. AES-128/256 ECB, raw and padded CBC, CTR-BE/LE, GCM-128/256, and default KMAC-based HBA-256. The source and production builds are protected. Initial qualification covers public NIST AESAVS KAT/MMT inputs, independently generated OpenSSL-backed reference comparisons, three repository CEX HBA known-answer fixtures, valid/invalid padding, authenticated rejection and output disposition, and disposal. The vector campaign exercises exact block boundaries and four-block scalar processing. Reference generation reports the actual distribution cryptography/OpenSSL versions; the reference is not a QSC implementation.

Four concurrent workflows: functional/sanitizer/coverage/static/disassembly, Dudect, CBMC, BINSEC. Dudect uses distinct fixed-length secret-key classes and the existing qualified one-million-observation budget. C-model and binary targets are selected operation contracts, not universal length coverage. The binary campaign uses the qualified non-RTM runtime and TLS model. The analysis workflow retains the release instruction inventory independently of the timing executable. Full target statuses, controls, logs and hashes are retained; the combined review resolves incomplete and failed targets before package acceptance.

Extended obligations: AES-NI and other compiler/ISA configurations, HBA HKDF/HMAC alternate build, additional counter carry and state contracts, expanded authenticated-mode boundary and fuzz coverage, full HBA design argument and final claims register. No symbolic network-protocol proof or duplicate mathematical AES proof is required. The first campaign is the initial core batch, not the final family closeout.

## Registered timing targets

- QSC-AES-TIMING-001: AES128 key expansion and encrypt block.
- QSC-AES-TIMING-002: AES256 key expansion and encrypt block.
- QSC-AES-TIMING-003: AES256 key expansion and decrypt block.
- QSC-AES-TIMING-004: AES256 four-block bitsliced encryption.
- QSC-AES-TIMING-005: AES256 CTR-LE bulk and partial block.
- QSC-AES-TIMING-006: AES256 CBC padded encryption.
- QSC-AES-TIMING-007: AES256 GCM encryption and GHASH.
- QSC-AES-TIMING-008: HBA256 KMAC-mode encryption.

## Registered formal targets

- QSC-AES-CBMC-001: qsa_cbmc_enc128.
- QSC-AES-CBMC-002: qsa_cbmc_enc256.
- QSC-AES-CBMC-003: qsa_cbmc_ctr256.
- QSC-AES-CBMC-004: qsa_cbmc_cbc256.
- QSC-AES-CBMC-005: qsa_cbmc_gcm256.
- QSC-AES-CBMC-006: qsa_cbmc_hba256.
- QSC-AES-CBMC-007: qsa_cbmc_padding.

- QSC-AES-CT-001: qsa_ct_enc128.
- QSC-AES-CT-002: qsa_ct_enc256.
- QSC-AES-CT-003: qsa_ct_dec256.
- QSC-AES-CT-004: qsa_ct_bulk256.
- QSC-AES-CT-005: qsa_ct_gcm256.
- QSC-AES-CT-006: qsa_ct_hba256.
- QSC-AES-CT-007: qsa_ct_padding.

Standards: FIPS 197, NIST SP 800-38A and SP 800-38D. Existing ACVP evidence is independently source/version reconciled before inheritance. HBA reference vectors are identified as repository-retained CEX vectors; they are not new independent design proofs.
