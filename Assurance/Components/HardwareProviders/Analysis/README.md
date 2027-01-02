# QSA-14C technical assessment

The provider interface lets an application request a signature from a token. The test used a software token and a separate verifier to check that the signature could be used outside the provider. The evidence covers a software token. Claims about physical key custody or a particular hardware device require separate evidence.

[Read the HardwareProviders assessment](../../../../Assurance-Reports/Components/HardwareProviders.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L789)

The tested foundation contracts have positive implementation evidence at the identified source and configuration. Acceptance is limited to the measured and verified properties.

## Findings

- Strong initial provider abstraction line coverage. Other provider units have no measured functions in the coverage configuration; selected static analyzer flags do not establish coverage of disabled providers.
- Sequential mock suites under TSan are not evidence of parallel hardware session correctness.
- Shared compilation diagnostic: testutils.c:280 ignores fgets return value in the existing interactive helper. Not exercised by the noninteractive driver; review separately without modifying protected tests.
- All fourteen jobs passed. GCC and Clang SoftHSM jobs recorded independent OpenSC ECDSA signature validation and separate-session lifecycle checks.
- Provider profile logs report passing synthetic suites; Windows native TPM P-256 explicitly skipped without QSC_TEST_NCRYPT_NAME. The Linux hwtpm coverage denominator is 24 compiled lines; it does not establish native TPM-device coverage.

## Remaining acceptance obligations

- Physical TPM, NCrypt, ATECC, SE050, PSA native and platform custody qualification remain equipment/SDK dependent. Classify residual backend and ownership contracts.

[Initial review](collective-review.json) | [Supplemental review](supplemental-review.json) | [Primary evidence](../Results/README.md)
