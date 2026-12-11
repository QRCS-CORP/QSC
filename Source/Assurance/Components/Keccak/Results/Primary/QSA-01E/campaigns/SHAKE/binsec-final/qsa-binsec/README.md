# SHAKE BINSEC verification

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Status: selected_verified

Dedicated GCC scalar executable with actual initialized static glibc dispatch slots and public x86 runtime scalars captured at main; restricted CPU feature profile; symbolic 264-byte input, fixed public buffer addresses and lengths; six one-shot length pairs and fragmented SHAKE256; relational execution from named entry to halt; concrete disjoint TLS region and shared initialized public stack guard; SysV direction flag clear; RTM disabled in native glibc feature selection; captured dispatch targets checked for transactional-memory variants before verification

| Test | Result |
|---|---|
| QSC-SHAKE-CT-CONTROL-001 | control_qualified |
| QSC-SHAKE-CT-CONTROL-002 | control_qualified |
| QSC-SHAKE-CT-001 | verified |
| QSC-SHAKE-CT-002 | verified |
| QSC-SHAKE-CT-004 | verified |
| QSC-SHAKE-CT-005 | verified |
| QSC-SHAKE-CT-006 | verified |
