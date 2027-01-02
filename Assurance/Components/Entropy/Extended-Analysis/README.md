# QSA-06 extended analytical review

The observations show how the tested providers handled requests. They do not measure the entropy available on a different device. The [implementation results](../../../../Assurance-Reports/Components/Entropy.md#3-recorded-results) identify the tested builds. The analysis below retains its original assumptions and limits.

[Read the Entropy assessment](../../../../Assurance-Reports/Components/Entropy.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L480)

**Source:** [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). **Status:** Selected extended verification complete; final transitive acceptance held.

[Core result register](../Results/results.json) · [Binary review register](binary-review.json) · [Dependency source identity](dependency-source-identity.json) · [Supplemental results](../Results/supplemental-results.json)

## Construction reconciliation

CSG: the deterministic strict byte-oriented profile is consistent with Algorithm 2 and Appendix B of [Kelsey, Lucks and Müller, XDRBG (2024)](https://doi.org/10.46586/tosc.v2024.i1.5-34). The inspected calls perform the corresponding instantiate, reseed and generate state transformations with SHAKE256 and the 64-byte secret state. Domain-separated operation framing and the 84-byte input bound make the byte-oriented encoding unambiguous: its terminal byte identifies both the operation and additional-input length. The output bound is 344 bytes per strict operation. The candidate's 384-bit initial and 256-bit reseed entropy requirements remain assumptions about the supplied seed, not consequences of byte count. The 32-byte legacy mode and chunked convenience interface are distinct compatibility/API policies, not independently standardized profiles. Security inheritance is conditional on the ideal-XOF analysis, the actual SHAKE256 implementation and entropy assumptions; no new proof of the full construction is asserted.

HCG: source inspection reconciles the deterministic HMAC-SHA512 state-update, instantiate, explicit reseed and generation mechanism with [SP 800-90A Rev. 1, section 10.1.2](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final). Key and V are 64-byte working values. Instantiate concatenates the caller-provided entropy, nonce and personalization logically, initializes the specified working values and sets the counter to one. Explicit reseed updates the working state and resets the counter. Generation performs the conditional pre-update, block-generation chain, post-update and counter increment. The 65,536-byte request bound and request interval are enforced by the byte-oriented interface. Independent reference sequences and bounded contracts support the inspected implementation. Automatic byte-threshold policies and legacy update wrappers are distinguished from the core mechanism and require separate interface applicability; standalone update is not an explicit entropy reseed. The tests do not independently qualify the entropy or nonce provenance, full outer DRBG interface, or historical validation status.

SecureRandom: the bounded integer mapping implements rejection followed by residue mapping. Conditional on uniform independent candidate words of width w, let M = 2^w and span s be nonzero. Rejecting the first M mod s possible values leaves M - (M mod s) candidates, a multiple of s; every residue occurs equally often. For the full domain, the zero-span sentinel selects the unmodified word. The argument assumes correct unsigned arithmetic and uniform candidate generation, and does not prove the underlying source's entropy. Supplemental tests check singleton endpoints, inverted intervals and small signed intervals. Full numeric API and lifecycle-race coverage remain separate obligations.

## Provider trust boundaries

ACP requires the operating-system provider. Host statistics and RDRAND are supplemental. The Linux source-seam tests confirm short/interrupted system acquisition, clearing on source failure, and ACP's mandatory CSP policy. The RDP test translation unit is built from original rdp.c with synthetic instruction and CPU-query boundaries; it independently exercises temporary failure, retry exhaustion and unavailable-source contracts. These tests do not alter deployed code or establish physical-source entropy. ETR's callback health checks are evaluated with public mock responses; no physical-device result or min-entropy estimate is assigned. CJP's native host timer and conditioning tests remain dependent on the recorded environment and do not establish a raw-source entropy assessment.

## Machine-code review

The original nine release profiles supplied 18 executables. All executable SHA-256 values matched their original results. Independent LLVM 17 decoding reconciled 36 selected erase/disposal symbol instances, covering 426 recorded rows (406 raw-byte/word rows, 20 macOS address/mnemonic rows). No discrepancies remained after normalizing grouped alignment bytes. Each CSG/HCG disposal wrapper passed the expected complete state length (88/152 bytes on these profiles) to the retained erasure routine. The selected implementations preserve explicit zero stores: GCC x86 byte loops, Clang x86 unrolled byte stores, ARM64 byte loops and MSVC repeated zero store. This is a scoped binary inspection, not relational verification of every secret-dependent call path or copies/register state.

## Dependency reconciliation

The selected SHA-3, SHA-2, memory, integer and configuration files match their earlier QSA-01/02 Git blobs exactly. The earlier SHAKE scalar acceptance and HMAC scoped evidence can be considered for matching configurations, with the corresponding proof and test limitations. Platform and shared utility acceptance, full compiler/backend equivalence and historical ACVTS provenance remain separate gates. No blanket inheritance or certification claim is made.

## Disposition

The supplemented evidence supports the evaluated implementation and specific design mappings under their recorded conditions. Remaining obligations are listed in the applicability register, including full applicable API/fuzz coverage, lifecycle concurrency, broader semantic/relational binary verification, platform-specific fault seams and the shared dependency gates. Raw entropy estimation and real external-device testing require the relevant assessed datasets and device.
