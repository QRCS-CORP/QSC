# SHA3 BINSEC verification

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Status: verified

Dedicated GCC scalar binary; all 25 state lanes symbolic secret, fixed public 24 rounds, fixed buffer/stack addresses; BINSEC relational execution from named entry to halt point

| Test | Result |
|---|---|
| QSC-SHA3-CT-CONTROL-001 | control_qualified |
| QSC-SHA3-CT-CONTROL-002 | control_qualified |
| QSC-SHA3-CT-001 | verified |
| QSC-SHA3-CT-002 | verified |
