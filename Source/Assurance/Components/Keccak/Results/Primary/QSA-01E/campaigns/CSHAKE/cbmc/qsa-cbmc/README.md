# CSHAKE CBMC verification

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Status: verified

CBMC exact allocated input/output buffers, arbitrary message, name, customization and update bytes at fixed public lengths; six cSHAKE and prefix/update targets; bytepad position and cleared-buffer checks, direct-state position contracts; bounds, pointer, signed arithmetic, shift and unwinding assertions

| Test | Result |
|---|---|
| QSC-CSHAKE-CBMC-CONTROL-001 | control_qualified |
| QSC-CSHAKE-CBMC-CONTROL-002 | control_qualified |
| QSC-CSHAKE-CBMC-001 | verified |
| QSC-CSHAKE-CBMC-002 | verified |
| QSC-CSHAKE-CBMC-003 | verified |
| QSC-CSHAKE-CBMC-004 | verified |
| QSC-CSHAKE-CBMC-005 | verified |
| QSC-CSHAKE-CBMC-006 | verified |
