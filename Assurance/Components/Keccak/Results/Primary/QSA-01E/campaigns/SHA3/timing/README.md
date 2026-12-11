# SHA3 compiled-code and timing evidence

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Status: screening_completed

## GitHub-hosted fixed-versus-random timing screening

| Test | Status | Samples in selected test | Maximum absolute t |
|---|---|---:|---:|
| QSC-SHA3-TIMING-CONTROL-001 | timing_difference_detected | 46145 | 225.2789447006249 |
| QSC-SHA3-TIMING-CONTROL-002 | no_timing_difference_detected | 982900 | 1.591996540496603 |
| QSC-SHA3-TIMING-001 | no_timing_difference_detected | 999263 | 1.296026329199137 |
| QSC-SHA3-TIMING-002 | no_timing_difference_detected | 999780 | 1.8890586822797168 |
| QSC-SHA3-TIMING-003 | no_timing_difference_detected | 999780 | 2.363352421862739 |
| QSC-SHA3-TIMING-004 | no_timing_difference_detected | 988789 | 3.3720749229653433 |

## Compiled-code evidence

Retained-binary instruction inventory: extracted_review_pending

## Subsequent qualification

Annotated data-flow review; formal binary verification; controlled-hardware timing repetitions; CBMC.
