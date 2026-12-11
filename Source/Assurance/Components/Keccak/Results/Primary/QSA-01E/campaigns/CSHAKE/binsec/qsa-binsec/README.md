# CSHAKE BINSEC verification

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Status: verified

Dedicated GCC scalar executable, actual initialized static glibc dispatch and public runtime scalars, disjoint TLS and shared public stack guard, SysV direction flag clear; symbolic 392-byte field buffer, fixed public lengths and addresses; six cSHAKE operation paths including exact-rate bytepad and direct-state update; complete relational exploration required for each selected target; RTM disabled in native glibc feature selection; captured dispatch targets checked for transactional-memory variants before verification

| Test | Result |
|---|---|
| QSC-CSHAKE-CT-CONTROL-001 | control_qualified |
| QSC-CSHAKE-CT-CONTROL-002 | control_qualified |
| QSC-CSHAKE-CT-001 | verified |
| QSC-CSHAKE-CT-002 | verified |
| QSC-CSHAKE-CT-003 | verified |
| QSC-CSHAKE-CT-004 | verified |
| QSC-CSHAKE-CT-005 | verified |
| QSC-CSHAKE-CT-006 | verified |
