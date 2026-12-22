# Assurance publication records 1.0

All relative JSON paths resolve from `Assurance/`. `index.json` maps subjects and stable test IDs to individual records. `observation` preserves the original tool result. `provenance` and `raw_result` identify the source result, configuration and execution. `primary_evidence` identifies retained logs; `trace` identifies a file or original archive/member pair. `links` identifies immutable historical runner and configuration revisions. `evidence_gap` identifies missing output. Review and publication acceptance are separate from execution outcomes. Original tool schemas and counts are preserved; no universal security inference is encoded.

## Current qualification and evidence lifecycle

The root [qualification-status.json](../../qualification-status.json) is the current subject-level disposition register. The index identifies each published subject and links its current status separately from its originating campaign records. Publication state, registered execution completion, analytical evidence, scoped acceptance and broader technical release acceptance are independent dimensions. The test and claim records retain the original source/configuration, outcome and review status. Shared campaigns are not additive across subjects.

A result summary's `record_lifecycle` links to the current subject status. `originating_publication_status` preserves the previous descriptor without using it as the present publication state. Historical findings are retained with their original evidence and an explicit current disposition. An archived execution result does not change when its publication state or retention locator changes. Archive availability, original byte identity and permanent retention are separate properties.
