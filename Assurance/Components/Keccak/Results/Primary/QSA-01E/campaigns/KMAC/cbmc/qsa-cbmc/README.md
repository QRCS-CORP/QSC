# KMAC CBMC verification

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Status: verified

Exact allocated buffers, arbitrary key/message/customization bytes at fixed public lengths; KMAC and KMACXOF across three rates, exact key and customization bytepad, fragmented update and right-encoding crossing; bounds, arithmetic, pointer, state-position and unwinding assertions

| Test | Result |
|---|---|
| QSC-KMAC-CBMC-CONTROL-001 | control_qualified |
| QSC-KMAC-CBMC-CONTROL-002 | control_qualified |
| QSC-KMAC-CBMC-001 | verified |
| QSC-KMAC-CBMC-002 | verified |
| QSC-KMAC-CBMC-003 | verified |
| QSC-KMAC-CBMC-004 | verified |
| QSC-KMAC-CBMC-005 | verified |
| QSC-KMAC-CBMC-006 | verified |
| QSC-KMAC-CBMC-007 | verified |
| QSC-KMAC-CBMC-008 | verified |
