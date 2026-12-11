# SHA3 CBMC verification

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Status: verified

C model: arbitrary 1600-bit states, valid allocated buffers, fixed 24 rounds; initialize/dispose all documented fields; standard and explicit bounds, pointer, signed arithmetic and shift checks

| Test | Result |
|---|---|
| QSC-SHA3-CBMC-CONTROL-001 | control_qualified |
| QSC-SHA3-CBMC-CONTROL-002 | control_qualified |
| QSC-SHA3-CBMC-001 | verified |
| QSC-SHA3-CBMC-002 | verified |
| QSC-SHA3-CBMC-003 | verified |
| QSC-SHA3-CBMC-004 | verified |
