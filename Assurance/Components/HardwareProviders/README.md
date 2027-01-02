# Hardware providers and PKCS#11 assurance and verification evidence

The provider interface lets an application request a signature from a token. The test used a software token and a separate verifier to check that the signature could be used outside the provider.

OpenSC verified the ECDSA signatures produced through SoftHSM. All seven initial and 14 supplemental targets passed. The evidence covers a software token. Claims about physical key custody or a particular hardware device require separate evidence.

[Methods, results and conclusion](../../../Assurance-Reports/Components/HardwareProviders.md) · [Qualification decision](../../qualification-status.json#L789)

**Campaign:** QSA-14C | **Disposition:** registered implementation qualification evidence consolidated.

[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)

## Qualification summary

Hardware providers and PKCS#11: 7/7 initial and 14/14 supplemental targets passed; scoped evidence retained. Evaluated scope: Synthetic provider contracts, PKCS#11 fixtures and SoftHSM, selected TLS signer adapters.

| Measurement | Outcome |
|---|---:|
| Initial targets passed | 7 |
| Supplemental targets passed | 14 |
| Successful targets | 21 |
| Primary archives | 22 |
| Current archives | 21 |
| Superseded archives | 1 |
| Github digest matches | 22 |
| Internal manifest entries verified | 0 |
| Stable test ids | 240 |
| Indexed execution records | 1402 |

## 1. Technology and implementation

The provider abstraction connects QSC to cryptographic provider interfaces, including PKCS#11 and selected TLS signer adapters. Synthetic and software-token tests have distinct scope from physical device qualification.

Synthetic provider contracts, PKCS#11 fixtures and SoftHSM, selected TLS signer adapters.

Original source: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Executed revisions and exact artifact profiles are retained in the result register.

## 2. Test methodology and acceptance criteria

Synthetic contracts, PKCS#11 and SoftHSM fixtures, independent OpenSC signature validation, session lifecycle, compiler and instrumented observations for enabled profiles.

Individual records identify completed observations, expected controls and the applicable analytical methods.

## 3. Execution environment

Recorded successful job labels include `ubuntu-24.04 / gcc / BASELINE / tsan`, `ubuntu-24.04 / gcc / BASELINE / asan-ubsan`, `ubuntu-24.04 / gcc / BASELINE / coverage`, `ubuntu-24.04 / clang / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / static`, `windows-2022 / msvc / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / native`, `softhsm (clang)`, `softhsm (gcc)`, `macos-15 / clang / BASELINE / native`. The [execution register](Results/README.md) locates precise settings and revisions.

## 4. Results by discipline

The 240 stable identifiers include synthetic provider and software-token evidence. The complete test index distinguishes current outcomes, unavailable devices and retained historical observations.

[Detailed registered test and archive index](Results/README.md).

GCC and Clang SoftHSM jobs recorded independent OpenSC ECDSA validation and separate-session lifecycle checks; physical-device qualification is separately scoped.

### Source coverage

Initial configuration: Linux GCC 13.3.0, Debug, BASELINE.

| Module | Executable lines | Lines executed | Branches reached | Branch outcomes taken |
| --- | --- | --- | --- | --- |
| hwprovider.c | 225 | 93.78% | 98.54% | 61.31% |
| hwatecc.c | Not measured | Not measured | Not measured | Not measured |
| hwncrypt.c | Not measured | Not measured | Not measured | Not measured |
| hwncrypttls.c | Not measured | Not measured | Not measured | Not measured |
| hwpkcs11tls.c | Not measured | Not measured | Not measured | Not measured |
| hwplatform.c | Not measured | Not measured | Not measured | Not measured |
| hwpsa.c | Not measured | Not measured | Not measured | Not measured |
| hwpsanative.c | Not measured | Not measured | Not measured | Not measured |
| hwse050.c | Not measured | Not measured | Not measured | Not measured |
| hwtpm.c | Not measured | Not measured | Not measured | Not measured |
| hwtpmquote.c | Not measured | Not measured | Not measured | Not measured |
| p11agree.c | Not measured | Not measured | Not measured | Not measured |
| p11keys.c | Not measured | Not measured | Not measured | Not measured |
| p11loader.c | Not measured | Not measured | Not measured | Not measured |
| p11session.c | Not measured | Not measured | Not measured | Not measured |
| p11sign.c | Not measured | Not measured | Not measured | Not measured |

Supplemental harnesses retain separate coverage denominators:

| Profile | Module | Lines executed |
| --- | --- | --- |
| GCC Debug PKCS11 synthetic fixture | p11agree | 93.06% |
| GCC Debug PKCS11 synthetic fixture | p11keys | 93.31% |
| GCC Debug PKCS11 synthetic fixture | p11loader | 89.93% |
| GCC Debug PKCS11 synthetic fixture | p11session | 96.25% |
| GCC Debug PKCS11 synthetic fixture | p11sign | 75% |
| GCC Debug provider-profile synthetic contracts | hwatecc | 98.88% |
| GCC Debug provider-profile synthetic contracts | hwse050 | 93.62% |
| GCC Debug provider-profile synthetic contracts | hwpsa | 97.96% |
| GCC Debug provider-profile synthetic contracts | hwplatform | 98.87% |
| GCC Debug provider-profile synthetic contracts | hwprovider | 89.78% |
| GCC Debug provider-profile synthetic contracts | hwpkcs11tls | 87.5% |
| GCC Debug provider-profile synthetic contracts | hwtpm | 100% |
| GCC Debug provider-profile synthetic contracts | hwtpmquote | 99.07% |
| GCC Debug provider-profile synthetic contracts | hwncrypt | Not measured |
| GCC Debug provider-profile synthetic contracts | hwncrypttls | Not measured |
| GCC Debug provider-profile synthetic contracts | hwpsanative | Not measured |

The [coverage register](Results/coverage.json) preserves the original artifact references and measured scope. Separate harness percentages are not aggregated.

## 5. Technical assessment

- All fourteen jobs passed. GCC and Clang SoftHSM jobs recorded independent OpenSC ECDSA signature validation and separate-session lifecycle checks.
- Provider profile logs report passing synthetic suites; Windows native TPM P-256 explicitly skipped without QSC_TEST_NCRYPT_NAME. The Linux hwtpm coverage denominator is 24 compiled lines; it does not establish native TPM-device coverage.

### Remaining acceptance scope

- Physical TPM, NCrypt, ATECC, SE050, PSA native and platform custody qualification remain equipment/SDK dependent. Classify residual backend and ownership contracts.

## 6. Evidence and reproduction

See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).
Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.

Executed workflow definitions:
- [assurance-qsa-14c-hardware-providers.yml](https://github.com/QRCS-CORP/QSC/blob/6b296cc08fb58486cb66a00d8e74638582e22848/.github/workflows/assurance-qsa-14c-hardware-providers.yml)
- [assurance-qsa-14c-supplemental.yml](https://github.com/QRCS-CORP/QSC/blob/6b296cc08fb58486cb66a00d8e74638582e22848/.github/workflows/assurance-qsa-14c-supplemental.yml)
- [assurance-qsa-14c-software-token.yml](https://github.com/QRCS-CORP/QSC/blob/6b296cc08fb58486cb66a00d8e74638582e22848/.github/workflows/assurance-qsa-14c-software-token.yml)
- [assurance-qsa-14c-provider-profiles.yml](https://github.com/QRCS-CORP/QSC/blob/6b296cc08fb58486cb66a00d8e74638582e22848/.github/workflows/assurance-qsa-14c-provider-profiles.yml)

| Resource | Content |
| --- | --- |
| [Execution evidence](Results/README.md) | Stable test records and runner provenance |
| [Technical assessment](Analysis/README.md) | Assessment and acceptance disposition |
| [Structured results](Results/results.json) | Machine-readable outcomes |
| [Claims](Results/claims.json) | Evidence-backed claims |
| [Coverage](Results/coverage.json) | Measured coverage scope |
| [Applicability](Results/applicability.json) | Qualified scope and conditions |
| [Primary evidence](Results/artifacts.json) | Original artifacts and provenance |
| [Dependencies](Results/dependency-map.json) | Dependency conditions and identity |
| [Component manifest](SHA256SUMS) | Component integrity |
| [Global manifest](../../SHA256SUMS) | Assurance integrity |
