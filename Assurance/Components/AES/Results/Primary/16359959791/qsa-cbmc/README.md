# AES CBMC verification

Source: 9f152147ba5cec62b443753dad9df3e1886da880

Status: selected_verified

Fixed public valid lengths; arbitrary key and fixture bytes; selected key expansion, CTR/CBC, GCM, HBA, disposal and padding contracts; bounds, arithmetic and unwinding checks

| Test | Result |
|---|---|
| QSC-AES-CBMC-CONTROL-001 | control_qualified |
| QSC-AES-CBMC-CONTROL-002 | control_qualified |
| QSC-AES-CBMC-003 | verified |
