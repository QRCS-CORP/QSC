# Technical security assessment requirement

Applicable to QSC component assurance publications, including the forthcoming SCB, QMAC and CSX campaigns, and subsequent QRCS cryptographic construction campaigns. This requirement supplements QSA-INF-03, QSA-INF-02, QSA-INF-02-PUB, QRCS-FAPS-1.0 and QRCS-CLIPS-1.0; it does not replace their evidence or approval gates.

## Required final README assessment

Every component README shall contain a prominent section titled `Final technical security assessment`. The section shall synthesize the actual results rather than merely enumerate tests or defer the entire assessment to limitations. It shall state a substantive overall technical judgement, supported by direct links to the relevant test records, primary evidence and design analysis. Positive conclusions shall be stated affirmatively where the evidence warrants them. Unfavourable findings and open obligations shall be accurately characterized and tied to the affected claims.

| Assessment dimension | Required evaluation |
|---|---|
| Design correctness | Reconcile specification, formal analysis, source, parameter profiles, mathematical properties and security invariants. |
| Security architecture | Assess the rationale of the construction, composition, key derivation and separation, state and transcript semantics, as applicable to the actual algorithm. |
| Implementation correctness | Evaluate independent reference agreement, known-answer tests, state transitions, boundary and rejection behavior, and configuration-specific equivalence. |
| Security engineering | Evaluate instrumentation, coverage, static diagnostics, fuzzing, concurrency, erasure, statistical timing, manual semantic machine-code review and selected formal/relational results as applicable. |
| Security strength | Record the applicable adversarial models, primitive assumptions, classical and quantum bounds, usage limits and cryptanalytic margins where established. Distinguish conditional reductions from proved mathematical properties and empirical findings. |
| Overall conclusion | State whether the design is well motivated, coherent and supported by the accumulated evidence; identify the precise security objectives and configurations supported, and any material conditions or unresolved obligations. |

## Execution and publication rules

- Apply the same depth of scrutiny as QSA-04, adapted to the actual security objectives and interface of SCB, QMAC or CSX. Determine applicability from the component specification and source; do not impose an AEAD security model on a construction with a different purpose.
- Preserve original research contributions and author attribution. Refer material new research conclusions and unresolved proof obligations to the author in accordance with QRCS-FAPS-1.0.
- Distinguish test execution, evidence integrity, scoped technical assessment, formal design acceptance and publication approval. A positive assessment may be supported before all proof obligations are closed, but must not imply their completion.
- Attach evidence links for every material conclusion; retain primary artifacts, source/configuration identities, controls and machine-readable records. Do not aggregate unlike measurements or repeated executions as unique tests.
- Avoid boilerplate caveats unrelated to the actual evidence. Do not claim security properties, security-bit levels or certification not supported by the records. Do not rerun unchanged successful tests simply to reformat the publication.
- Record new or revised material claims in the component and central registers through their respective publication owners, with appropriate scope and acceptance status.

The [RCS final technical security assessment](../Components/RCS/README.md#final-technical-security-assessment) provides the first example of this publication format.
