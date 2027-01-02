# SLH-DSA SHAKE digital signatures

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/SLH-DSA/Results/README.md) · [Results](../../Assurance/Components/SLH-DSA/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**The six standard SHAKE parameter sets produced the expected results on 103 public examples.** These included 22 cases where the required response was to reject a prehash that did not meet the security-strength policy.

SLH-DSA signs a message and checks the signature with a public key. A correct verifier must also reject inputs that the reference marks invalid.

[Qualification decision](../../Assurance/qualification-status.json#L935) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The SHAKE-128s, 128f, 192s, 192f, 256s and 256f profiles cover direct message signing and supported prehash interfaces. The campaign evaluated the QRCS SHAKE-512s extension and four compatibility interfaces separately. The public examples exclude SHA2 profiles and internal interfaces.

| QSA-08B | Evaluated configuration |
|---|---|
| Revisions | Production [0b097146](https://github.com/QRCS-CORP/QSC/commit/0b0971465700d73aa1bc27854e97826b07871cbf) · Implementation analysis [05fa459b](https://github.com/QRCS-CORP/QSC/commit/05fa459bc58777ac3f7212fb7c73f097aed7ebcd) |
| Platforms and builds | The 167 builds spanned scalar, AVX2, AVX-512 and ARM64 configurations with GCC, Clang, MSVC and Apple Clang. All 20 profiles covered the standard sets, 15 covered the extension and eight release profiles covered each compatibility interface. |

## 2. How the review evaluated the implementation

The team compared key generation, signing and verification with NIST ACVP examples across 20 profiles. Separate checks exercised deterministic and randomized signing, signed messages with attached signatures, context limits, randomness failures and invalid signatures. Checks on address encoding examined whether internal hash operations receive the intended address fields.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Public examples | The 81 agreement cases and 22 required rejections ran on all 20 profiles. The 2,060 executions included 440 correct policy rejections. |
| Interface coverage | The 2,394 native case executions included 30 for SHAKE-512s and 64 across the compatibility interfaces. These 94 cases fall outside the standard fixture comparison. |
| Robustness | Eight sanitizer profiles reported no failures in 930 cases. Scalar and AVX2 builds completed 4,000 verification calls with modified inputs. |
| Address handling | CBMC verified 9,988 checks on address encoding and 10,211 on isolation when copying keypair address fields. BINSEC verified serialization for the selected model with symbolic address words. |
| Timing | Eight observations covering 8,398,152 samples detected no timing difference in the scalar SHAKE-128f address pseudorandom function and single-input tweakable hash. |

## 4. Final technical security assessment

The public examples support both signature interoperability for the selected inputs and enforcement of the prehash policy. The address checks establish specific encoding properties, and the timing evidence covers two scalar operations.

Independent reproduction and wider public corpus coverage remain open. Broader acceptance also requires complete release code review, wider leakage and fault analysis, further API lifetime checks and confirmation of the matching dependencies.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/SLH-DSA/README.md) · [Technical analysis](../../Assurance/Components/SLH-DSA/Analysis/README.md) · [Coverage](../../Assurance/Components/SLH-DSA/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/SLH-DSA/Results/README.md) · [Results](../../Assurance/Components/SLH-DSA/Results/results.json) · [Artifact register](../../Assurance/Components/SLH-DSA/Results/artifacts.json) |
| Recorded runs | [49908344266](https://github.com/QRCS-CORP/QSC/actions/runs/49908344266) · [49908480185](https://github.com/QRCS-CORP/QSC/actions/runs/49908480185) · [49933030369](https://github.com/QRCS-CORP/QSC/actions/runs/49933030369) |
| Which conclusions apply? | [Claims](../../Assurance/Components/SLH-DSA/Results/claims.json) · [Method applicability](../../Assurance/Components/SLH-DSA/Results/applicability.json) · [Dependencies](../../Assurance/Components/SLH-DSA/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
