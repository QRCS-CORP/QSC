# QSC Keccak and SHA-3: Interim assurance summary

Source revision: `9f152147ba5cec62b443753dad9df3e1886da880`.

The GCC 14.2.0 Linux x86-64 scalar qualification establishes reference-vector agreement for both 24-round Keccak permutation implementations and the selected SHA-3 one-shot and incremental profiles. Both functional and sanitizer builds completed all nine registered test groups. GCC static analysis completed with zero diagnostics. All 14 selected functions executed, with 2,473 of 2,480 measured lines and 75 of 130 measured branches covered.

Dudect completed fixed-versus-random timing screening on the two permutations and SHA3-256 short- and long-message paths. Each target accumulated 999,780 accepted uncropped measurements; the maximum absolute t statistics were 1.296, 1.889, 2.363 and 3.372 respectively, below the selected detection threshold of 10. Both measurement controls qualified.

The retained optimized executable includes the expected public pointer and round-count validation branches. Context disposal retains two 200-byte secure-erasure calls and the position reset.

## Evidence index

- [Functional and sanitizer campaign](https://github.com/QRCS-CORP/QSC/actions/runs/48143058050)
- [Static analysis, coverage and disassembly](https://github.com/QRCS-CORP/QSC/actions/runs/48152572844)
- [Timing screening and binary instruction inventory](https://github.com/QRCS-CORP/QSC/actions/runs/48154865281)
- [Machine-readable interim manifest](interim-manifest.json)

## Qualification closeout

The initial CBMC execution returned successful target property results and the intended control counterexample. The formal result adapter requires qualification: its expected status capitalization did not match the tool output. BINSEC exited during invocation. The corrected runner is executing in [formal retry 48184643077](https://github.com/QRCS-CORP/QSC/actions/runs/48184643077).

Remaining closeout items are the formal runner qualification, annotated binary data-flow review, disposition of applicable coverage gaps, immutable toolchain locking and durable artifact publication. This is a development-branch evidence record for QRCS review.
