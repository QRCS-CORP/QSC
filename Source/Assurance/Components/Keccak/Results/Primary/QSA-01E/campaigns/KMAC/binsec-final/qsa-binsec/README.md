# KMAC BINSEC verification

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Status: selected_verified

Dedicated GCC scalar executable with captured initialized static libc runtime dispatch and public x86 scalars, disjoint TLS guard and clear DF; symbolic key/message/customization bytes at fixed public lengths and addresses; eight operation-specific targets, complete relational exploration required; RTM disabled in native glibc feature selection; captured dispatch targets checked for transactional-memory variants before verification

| Test | Result |
|---|---|
| QSC-KMAC-CT-CONTROL-001 | control_qualified |
| QSC-KMAC-CT-CONTROL-002 | control_qualified |
| QSC-KMAC-CT-001 | verified |
| QSC-KMAC-CT-003 | verified |
| QSC-KMAC-CT-004 | verified |
| QSC-KMAC-CT-005 | verified |
| QSC-KMAC-CT-006 | verified |
| QSC-KMAC-CT-007 | verified |
