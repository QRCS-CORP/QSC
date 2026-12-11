# KMAC execution summary

Status: pass

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Scope: GCC scalar functional and sanitizer campaign only.

## release

Status: pass

- QSC-KMAC-FUNC-001: pass — KMAC128 NIST known-answer vector
- QSC-KMAC-FUNC-002: pass — KMAC256 NIST known-answer vector
- QSC-KMAC-FUNC-003: pass — KMAC128 fixed-output matrix
- QSC-KMAC-FUNC-004: pass — KMAC128 full incremental update
- QSC-KMAC-FUNC-005: pass — KMAC128 fragmented incremental update
- QSC-KMAC-FUNC-006: pass — KMAC128 KMACXOF output matrix
- QSC-KMAC-FUNC-007: pass — KMAC128 four-lane scalar fallback
- QSC-KMAC-FUNC-008: pass — KMAC128 eight-lane scalar fallback
- QSC-KMAC-FUNC-009: pass — KMAC256 fixed-output matrix
- QSC-KMAC-FUNC-010: pass — KMAC256 full incremental update
- QSC-KMAC-FUNC-011: pass — KMAC256 fragmented incremental update
- QSC-KMAC-FUNC-012: pass — KMAC256 KMACXOF output matrix
- QSC-KMAC-FUNC-013: pass — KMAC256 four-lane scalar fallback
- QSC-KMAC-FUNC-014: pass — KMAC256 eight-lane scalar fallback
- QSC-KMAC-FUNC-015: pass — KMAC512 fixed-output matrix
- QSC-KMAC-FUNC-016: pass — KMAC512 full incremental update
- QSC-KMAC-FUNC-017: pass — KMAC512 fragmented incremental update
- QSC-KMAC-FUNC-018: pass — KMAC512 KMACXOF output matrix
- QSC-KMAC-FUNC-019: pass — KMAC512 four-lane scalar fallback
- QSC-KMAC-FUNC-020: pass — KMAC512 eight-lane scalar fallback
## asan-ubsan

Status: pass

- QSC-KMAC-FUNC-001: pass — KMAC128 NIST known-answer vector
- QSC-KMAC-FUNC-002: pass — KMAC256 NIST known-answer vector
- QSC-KMAC-FUNC-003: pass — KMAC128 fixed-output matrix
- QSC-KMAC-FUNC-004: pass — KMAC128 full incremental update
- QSC-KMAC-FUNC-005: pass — KMAC128 fragmented incremental update
- QSC-KMAC-FUNC-006: pass — KMAC128 KMACXOF output matrix
- QSC-KMAC-FUNC-007: pass — KMAC128 four-lane scalar fallback
- QSC-KMAC-FUNC-008: pass — KMAC128 eight-lane scalar fallback
- QSC-KMAC-FUNC-009: pass — KMAC256 fixed-output matrix
- QSC-KMAC-FUNC-010: pass — KMAC256 full incremental update
- QSC-KMAC-FUNC-011: pass — KMAC256 fragmented incremental update
- QSC-KMAC-FUNC-012: pass — KMAC256 KMACXOF output matrix
- QSC-KMAC-FUNC-013: pass — KMAC256 four-lane scalar fallback
- QSC-KMAC-FUNC-014: pass — KMAC256 eight-lane scalar fallback
- QSC-KMAC-FUNC-015: pass — KMAC512 fixed-output matrix
- QSC-KMAC-FUNC-016: pass — KMAC512 full incremental update
- QSC-KMAC-FUNC-017: pass — KMAC512 fragmented incremental update
- QSC-KMAC-FUNC-018: pass — KMAC512 KMACXOF output matrix
- QSC-KMAC-FUNC-019: pass — KMAC512 four-lane scalar fallback
- QSC-KMAC-FUNC-020: pass — KMAC512 eight-lane scalar fallback

Pending: operation_specific_binary_review, timing, formal_c, formal_binary, publication
