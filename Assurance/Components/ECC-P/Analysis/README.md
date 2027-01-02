# QSA-10A / QSA-10B extended implementation assessment

The prime-field interfaces expose key agreement and digital signatures. The review compared the generic and curve-specific calls with independently calculated results. These counts form part of the shared elliptic-curve campaign. Each conclusion applies to its curve and interface.

[Read the ECC-P assessment](../../../../Assurance-Reports/Components/ECC-P.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L962)

[Prime-field component](../README.md) · [Edwards and Montgomery component](../../ECC-Edwards/README.md) · [Result register](../Results/results.json) · [Primary evidence](../Results/artifacts.json)

## Scoped implementation evidence

The evaluated production revision is `edaab8bed402a08d1c2716492545553abf59afb0`. The native results establish reference correspondence and scoped regression across 18 hosted native and instrumented configurations. The source-pinned Z3 models establish 13 manually translated source-derived contracts and five abstract field range/congruence obligations under the specified assumptions. They are not an automatic proof of the compiled implementation. CBMC 6.10.0 discharged four scalar-mask helper/control obligations; these represent two distinct helper contracts tested by two methods. Complete-call obligations used actual source, symbolic synthetic inputs, bounded public sizes, pointer, bounds and arithmetic checks, explicit unwinding assertions and a 90-second cap. All 25 reached the resource limit; no whole-call C-model proof is asserted.

The timing campaign registered 220 hosted screens across 11 configurations, each using 512 balanced synthetic fixture pairs and an absolute Welch t threshold of 4.5. No threshold crossing was recorded. This evidence is specific to the recorded operations and virtualized host conditions. Fourteen standalone fixed-control-and-address binary helper screens passed; four unsupported configurations were not executed. The separate local campaign retained 60 timing screens and six standalone binary helper screens. The timing and helper results concern the identified operations, public conditions and binary entry points.

## Relational binary analysis

The relational campaign uses a version-qualified x86-64 decoder and a report parser requiring reconciled exploration counts, completed paths, nonvacuous consistent checks and a complete secure status. Thirteen parser regressions passed in each of three hosted jobs; three standalone bounded positive-control proofs completed. Original tool and parser attempts are retained in the [execution evidence](../Results/README.md).

| Relational campaign | Count |
|---|---:|
| Successful workflow executions | 3 |
| Bounded positive controls completed | 3 |
| Whole-call attempts | 60 |
| Whole-call proofs completed | 0 |
| Not proved or tool incomplete | 38 |
| Review required, not proved | 15 |
| Resource limit | 7 |

The whole-call query dispositions describe completion of the relational proof procedure, with 38 incomplete or unproved queries, 15 requiring technical review and seven reaching a resource limit. These dispositions are not established implementation defects. The campaign retains execution instructions, statuses and evidence digests.

## Design and inherited acceptance

P-256/P-384/P-521 ECDH and ECDSA employ their standardized domain parameters and interfaces. X25519/X448 and Ed25519/Ed448 implement their respective standardized Montgomery and Edwards interfaces. The design basis comprises the applicable NIST elliptic curve and signature standards, RFC 7748 and RFC 8032; implementation conformance does not replace mathematical security assumptions or a composition argument. Whole-call binary verification, remaining source-level property proofs, source coverage, dedicated static and fuzz analysis, full semantic review, and exact matching upstream SHA-2, SHAKE, randomness and utility acceptance are held.

Reproduction records remain pinned in the [qualification workflow](https://github.com/QRCS-CORP/QSC/blob/f8fc36b0568f532c33b5e67fc1ac9de8a0a5d94e/.github/workflows/assurance-ecc.yml), [analysis workflow](https://github.com/QRCS-CORP/QSC/blob/aeebd6f3b1510dc0411a4c14d0ba5ce770bca725/.github/workflows/assurance-ecc-analysis.yml) and original GitHub Actions runs in the [test index](../Results/README.md).
