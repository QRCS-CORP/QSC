# Edwards and Montgomery elliptic curve assurance and verification evidence

X25519 and X448 let two parties agree on key material. Ed25519 and Ed448 let a recipient verify a signed message. The test record separates the two operations.

The evaluated interfaces completed 864 native group executions and 144 independent reference comparisons. These counts form the Edwards and Montgomery portion of the elliptic-curve campaign. The shared jobs count once.

[Methods, results and conclusion](../../../Assurance-Reports/Components/ECC-Edwards.md) · [Qualification decision](../../qualification-status.json#L990)

**Campaign QSA-10B | Native implementation qualification complete; selected analytical properties verified**

[Master catalogue](../../README.md) · [Prime-field elliptic curves](../ECC-P/README.md) · [Shared test index](../ECC-P/Results/README.md) · [Primary evidence](../ECC-P/Results/artifacts.json) · [Technical assessment](../ECC-P/Analysis/README.md)

## Qualification summary

Edwards and Montgomery elliptic curves (EdDH and EdDSA): 18/18 shared native jobs successful; reference, instrumented and selected analytical evidence consolidated. Evaluated scope: X25519, X448, Ed25519, Ed448; generic and explicit APIs; assessed native profiles.

## 1. Technology and implementation

The QSC EdDH and EdDSA implementations provide X25519 and X448 Montgomery-curve key agreement, and Ed25519 and Ed448 Edwards-curve digital signatures. The campaign exercises generic selectors and explicit per-curve interfaces with independent synthetic reference fixtures, native lifecycle and rejection cases, and instrumented execution. The constructions follow the respective RFC 7748 and RFC 8032 interface and encoding conventions within the evaluated API scope. Primitive results do not establish the security of higher-layer key exchange or signature composition.

Evaluated production revision: [edaab8bed402a08d1c2716492545553abf59afb0](https://github.com/QRCS-CORP/QSC/commit/edaab8bed402a08d1c2716492545553abf59afb0). See the [native qualification revision](https://github.com/QRCS-CORP/QSC/commit/f8fc36b0568f532c33b5e67fc1ac9de8a0a5d94e), [bounded analysis revision](https://github.com/QRCS-CORP/QSC/commit/aeebd6f3b1510dc0411a4c14d0ba5ce770bca725), and [corrected binary campaign revision](https://github.com/QRCS-CORP/QSC/commit/b4ba88df0b212149768d5cada3d843fe79a83869).

### 1.1 EdDH

| Variant | Evaluated scope | Exact source |
|---|---|---|
| X25519 | Generic and explicit key generation and agreement | [eddh25519.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/eddh25519.c) |
| X448 | Generic and explicit key generation and agreement | [eddh448.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/eddh448.c) |

### 1.2 EdDSA

| Variant | Evaluated scope | Exact source |
|---|---|---|
| Ed25519 | Generic and explicit key generation, signing and verification | [eddsa25519.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/eddsa25519.c) |
| Ed448 | Generic and explicit key generation, signing and verification | [eddsa448.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/eddsa448.c) |

Shared arithmetic is implemented in [ed25519.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/ed25519.c) and [ed448.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/ed448.c). Native, forced portable and applicable accelerated arithmetic configurations are recorded in the [profile matrix](../ECC-P/Results/results.json). Secret-processing operations, public encodings and the SHA-2, SHAKE, randomness and memory dependencies are distinguished in the qualification and formal scope.

## 2. Test methodology and acceptance criteria

QSA-10B shares the 18-profile native qualification and 12-job bounded mathematical and timing campaign with QSA-10A. The native matrix includes Linux GCC/Clang x64, Windows MSVC x64, Linux GCC ARM64 and Apple Clang ARM64, together with seven sanitizer profiles. Python cryptography and its OpenSSL backend provide the independent synthetic reference; native and tool inventories are retained in the original archives.

The source-anchored mathematical models and actual-C scalar-mask proof controls assess selected arithmetic and encoding contracts. The fixed-input timing screens and bounded machine-code helper screens examine scoped behavior, not complete noninterference. Complete-call CBMC and calibrated BINSEC attempts are documented in the shared technical assessment.

## 3. Execution environment

The [execution register](../ECC-P/Results/README.md) identifies exact profiles, source identities and corresponding primary artifacts.

## 4. Results by discipline

| QSA-10B native measure | Hosted result |
|---|---:|
| Successful native profile jobs (shared) | 18/18 |
| Release / sanitizer profiles | 11 / 7 |
| Native named group executions (Edwards selectors) | 864 |
| Independent reference comparisons (Edwards selectors) | 144 |
| Stable Edwards/Montgomery functional/reference test identifiers | 28 |

Each of the two selectors completed 24 native groups and four reference comparisons per configuration. The [shared result register](../ECC-P/Results/results.json) and [test index](../ECC-P/Results/README.md) identify observations separately from unique group identities.

### 3.1 Extended verification and applicability

The shared QSA-10A/B campaign recorded 220 hosted timing screens without a threshold crossing, 18 bounded SMT counterexample queries resolved UNSAT, 14 completed standalone binary helper screens and four bounded CBMC helper/control proof completions. Three BINSEC positive controls completed. The 25 complete-call CBMC obligations reached their resource limits; the 60 whole-call relational queries retained their inconclusive analytical dispositions. These shared counts are not additive with QSA-10A. No executable-line, branch, dedicated static-analysis or fuzz coverage is asserted.

## 5. Technical assessment

Independent reference comparisons and native regression establish the recorded functional correspondence of X25519, X448, Ed25519 and Ed448 through the evaluated generic and explicit interfaces. Bounded scalar-mask contracts and selected source models establish the documented analytical properties. The qualification register retains the outstanding formal and binary noninterference, coverage, design evaluation and upstream dependency acceptance obligations.

## 6. Evidence and reproduction

| Record | Description |
|---|---|
| [Shared test index](../ECC-P/Results/README.md) | Individual stable IDs and original archive links |
| [Shared result register](../ECC-P/Results/results.json) | Hosted and local execution metrics, platform profiles and dispositions |
| [Original archive register](../ECC-P/Results/artifacts.json) | Identity and integrity of the retained primary evidence |
| [Native workflow](https://github.com/QRCS-CORP/QSC/blob/f8fc36b0568f532c33b5e67fc1ac9de8a0a5d94e/.github/workflows/assurance-ecc.yml) | Executed profile procedure |
| [Bounded analysis](../ECC-P/Analysis/README.md) | Formal, timing and binary scope |
| [Claims](Results/claims.json) · [Applicability](Results/applicability.json) · [Dependencies](Results/dependency-map.json) | Recorded property and acceptance conditions |
| [SHA-256 manifest](SHA256SUMS) | Repository-present component evidence integrity |

All execution archives are retained with the shared QSA-10A/B campaign. No additional execution is asserted by integration.

[Global integrity manifest](../../SHA256SUMS).
