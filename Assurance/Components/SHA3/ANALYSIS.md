# QSA-01A: Static analysis, coverage and compiled-code extraction

Status: development campaign. The source baseline remains 9f152147ba5cec62b443753dad9df3e1886da880.

## Methods

| Test ID | Method | Acceptance / interpretation |
|---|---|---|
| QSC-SHA3-STATIC-001 | GCC 14 -fanalyzer, JSON diagnostics | Known null-dereference positive control detected; clean control produces no warnings. Inspect all SHA-3 diagnostics. No diagnostics is not a proof of memory safety. |
| QSC-SHA3-COV-001 | GCC 14 gcov JSON, scalar -O0 | All nine functional groups pass; identify executed functions, uncovered lines and branches. Disposition of applicable gaps is a separate review gate. |
| QSC-SHA3-BINARY-001 | GNU objdump, scalar -O2 | All ten selected symbols present and disassembled; retain full executable and instruction streams. Manual data-flow review and formal verification are separate obligations. |

The prior functional/sanitizer campaign is retained as GitHub run 48143058050, artifact 16207651304. The new coverage and release builds repeat functional checks only to establish the behavior of those distinct binaries. Coverage applies to the instrumented configuration, not the optimized binary. The focused build links unchanged SHA-3, integer and memory utility translation units; it does not represent every full-library link configuration.

## Reproduction

Run the dedicated GitHub Actions workflow on the assurance branch. The reusable entry point is:

    python3 Assurance/Common/Runners/gcc_analysis.py Assurance/Components/SHA3/analysis.json "$RUNNER_TEMP/qsa01a-analysis"

Tool versions, exact commands, source and assurance identities, diagnostic logs, gcov JSON, selected symbols, binaries, hashes and structured outcomes are retained. The workflow records extraction and execution, not a constant-time proof. Hosted environment versions are recorded but not yet fully locked.

## Open obligations

Review analyzer findings and coverage gaps. Complete the annotated machine-code review, BINSEC compatibility qualification and appropriate timing and CBMC verification. Prepare publication summaries and claim records only after evidence review. Falcon and HQC remain deferred. No existing QSC files may be modified without explicit authorization.
