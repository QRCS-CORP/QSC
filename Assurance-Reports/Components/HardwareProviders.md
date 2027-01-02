# Key providers and PKCS #11 integration

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/HardwareProviders/Results/README.md) · [Results](../../Assurance/Components/HardwareProviders/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**OpenSC independently validated ECDSA signatures produced through the SoftHSM software token.** The same qualification exercised separate token sessions and selected TLS signing interfaces.

The provider interface lets an application request a signature from a token. The test used a software token and a separate verifier to check that the signature could be used outside the provider.

[Qualification decision](../../Assurance/qualification-status.json#L789) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The assessment covers the provider abstraction, simulated provider operations, PKCS #11 fixtures, SoftHSM and selected TLS signer adapters. Hardware custody depends on the actual device and its driver.

| QSA-14C | Evaluated configuration |
|---|---|
| Revisions | Production [4889ff08](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) · Workflow files [6b296cc0](https://github.com/QRCS-CORP/QSC/commit/6b296cc08fb58486cb66a00d8e74638582e22848) |
| Platforms and builds | Baseline builds used Ubuntu 24.04, Windows Server 2022 and macOS 15. Both GCC and Clang ran the SoftHSM profiles. Linux supplied the initial instrumented and coverage workloads. |

## 2. How the review evaluated the implementation

A separate signature verifier checked the software token output. This gives an independent result for the signature while session lifecycle checks evaluate how QSC opens and uses provider sessions.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Qualification targets | All seven initial and fourteen supplemental targets passed. |
| Independent validation | Both SoftHSM compiler profiles recorded OpenSC validation of ECDSA signatures and separate-session lifecycle checks. |
| Provider abstraction | The initial Linux GCC debug run reached 93.78% of the 225 executable lines in hwprovider.c. |
| Device applicability | The Windows native TPM P-256 case was skipped because the named key setting was absent. The Linux TPM coverage record measured a 24-line compiled subset. |

## 4. Final technical security assessment

The results establish the tested provider behaviour and signature compatibility with a separate verifier. The mock session workload ran sequentially, so its thread diagnostics apply to that sequence.

Physical TPM, NCrypt, ATECC, SE050 and native PSA backends still require their corresponding equipment or SDK. Key custody, concurrent hardware sessions and the remaining backend ownership contracts require device-specific evidence.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/HardwareProviders/README.md) · [Technical analysis](../../Assurance/Components/HardwareProviders/Analysis/README.md) · [Coverage](../../Assurance/Components/HardwareProviders/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/HardwareProviders/Results/README.md) · [Results](../../Assurance/Components/HardwareProviders/Results/results.json) · [Artifact register](../../Assurance/Components/HardwareProviders/Results/artifacts.json) |
| Which conclusions apply? | [Claims](../../Assurance/Components/HardwareProviders/Results/claims.json) · [Method applicability](../../Assurance/Components/HardwareProviders/Results/applicability.json) · [Dependencies](../../Assurance/Components/HardwareProviders/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
