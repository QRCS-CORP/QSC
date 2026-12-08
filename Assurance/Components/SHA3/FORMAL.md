# QSA-01A: Formal implementation and binary verification

## Scope

The scalar Keccak-f[1600] verification campaign uses the protected QSC source revision 9f152147ba5cec62b443753dad9df3e1886da880. CBMC establishes C-model properties; BINSEC examines a dedicated GCC 14 x86-64 scalar executable with named analysis entry points. Both tools have deliberately failing and valid control fixtures.

| ID | Verification objective |
|---|---|
| QSC-SHA3-CBMC-001 | Initialization clears every documented field from arbitrary state |
| QSC-SHA3-CBMC-002 | Disposal clears every documented field from arbitrary state |
| QSC-SHA3-CBMC-003 | Compact 24-round permutation memory and arithmetic properties |
| QSC-SHA3-CBMC-004 | Unrolled 24-round permutation memory and arithmetic properties |
| QSC-SHA3-CT-001 | Compact 24-round permutation secret-independent binary execution |
| QSC-SHA3-CT-002 | Unrolled 24-round permutation secret-independent binary execution |

## Method

CBMC 6.8.0 models arbitrary input objects, valid allocated state buffers and a fixed public 24-round count. The loop bound is 202 with unwinding assertions enabled. Required lifecycle postconditions cover 25 lanes, 200 buffer bytes and the position field. The actual QSC sources are supplied without stubs. Verification requires a successful tool conclusion, a nonempty property register and all evaluated properties successful. The failing control must produce the intended counterexample.

BINSEC 0.11.3 starts at dedicated public entry points, with a concrete stack pointer and all 1600 state bits marked secret. The round count and object addresses are public; execution terminates at the named halt point. The executable is statically linked for symbolic execution, with its own binary identity. The depth budget is 100,000 and the per-test timeout is 300 seconds. Successful verification requires the reported secure result and exhausted exploration worklist. The positive control must expose a control-flow difference; the negative control must complete securely.

The primary evidence includes tool outputs, configuration scripts, commands, tool versions, source and executable hashes, structured test outcomes and the SHA-256 artifact manifest.

## Reproduction

The branch workflow runs separate CBMC and BINSEC jobs, so each tool's results are retained independently. Tool source/package versions are pinned; the installed transitive dependencies and hosted image are recorded by the workflow. See [CBMC](https://www.cprover.org/cbmc/) and [BINSEC constant-time methodology](https://binsec.github.io/binsec-tutorial/docs/tutorial-security-properties/constant-time/).
