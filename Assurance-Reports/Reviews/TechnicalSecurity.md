# How to assess a QSC security claim

[QSC assurance](../README.md) · [Component assessment requirements](../../Assurance/Common/Technical-Security-Assessment.md) · [Report structure](../../Assurance/Common/Component-Report-Standard.md)

**The final technical security assessment explains what an engineer can rely on and under which conditions.** It connects a design property to a specific implementation, usage contract and body of evidence. Start with the component's intended purpose, then check the conditions that matter for the proposed deployment.

The final assessment connects a measured property to a caller decision. For example, a parser can read a certificate successfully while the application still has to decide whether it trusts the issuer.

The final section in each component report states the operating assumptions and the configurations covered by the observations.

## Six questions for each component

| Question | What a reader should be able to verify |
|---|---|
| Does the design match the specification? | The mathematical properties, parameters and state transitions correspond to the described construction. The report identifies any differences between the paper, model and source. |
| How does the component fit into a system? | The report identifies the required inputs, key separation, state ownership and message ordering. It explains which conditions the caller supplies. |
| What behaviour did the implementation demonstrate? | Known answers, independent references and native observations establish the recorded outputs, boundary cases, rejection behaviour and agreement across the tested configurations. |
| Which implementation properties did the engineering review examine? | Identify the operations covered by instrumentation, code coverage, fuzzing, static analysis, concurrency review, erasure inspection, statistical timing or bounded verification. A compiled-code conclusion applies to the recorded binary and paths. |
| What security conclusion follows? | Identify the adversary model, assumptions, usage limits and applicable quantitative results. A probability bound depends on its stated resources. Key length alone does not establish a security rating. |
| What decision does the evidence support? | The report states the supported objectives and profiles, explains material limitations and links each conclusion to its records. Any remaining requirement belongs beside the claim it affects. |

## Applying the assessment

**A message authentication example.** The [QMAC design proof](../Lean4/QMAC.md) establishes that dividing the same message into different chunks preserves the tag. A claim about the chance of accepting a forgery has additional conditions, including nonce use and the derivation of the two secret values. The [implementation report](../Components/QMAC.md) identifies the C operations, configurations and tests examined. These three results answer different questions about the same algorithm.

**A resource accounting example.** The [SCB design proof](../Lean4/SCB.md) accounts for the workspace and hash input used by the specified algorithm. The [SCB implementation report](../Components/SCB.md) records the evaluated generation paths and their behaviour. Cost accounting tells an integrator how the algorithm uses resources. Security conclusions about the generated output depend on the seed and the assumptions in the output model.

**A record processing example.** The [RCS](../Lean4/RCS.md) and [CSX](../Lean4/CSX.md) proofs distinguish a new context for each record from a context carried across checkpoints. An application must enforce the relevant counter and replay rules and withhold pending plaintext until verification succeeds. The original [RCS assessment](../../Assurance/Components/RCS/README.md#final-technical-security-assessment) illustrates how a component report relates the design to implementation evidence.

## Reading a decision

1. Find the property in the [claim register](../../Assurance/claims.json) and match the parameter profile and source revision.
2. Follow the [test index](../../Assurance/index.json) to the individual result. Use the original archive or proof record to check what the method established.
3. Consult the [applicability record](../../Assurance/applicability.json) and [dependency map](../../Assurance/dependency-map.json) for the conditions that must hold in the target build.
4. Read the [component decision](StatusReconciliation.md) alongside the [release decision](ReleaseQualification.md). Publication makes the evidence available. Release approval takes account of the outstanding obligations across the full configuration.

## Publication responsibilities

The QRCS assessment requirement supplements QSA-INF-03, QSA-INF-02, QSA-INF-02-PUB, QRCS-FAPS-1.0 and QRCS-CLIPS-1.0. The component and central register owners record material changes to claims and decisions. Reports retain author attribution and refer new research conclusions and unresolved proof obligations to the author under QRCS-FAPS-1.0. The original component records preserve the measured revisions, artifacts and approval history.
