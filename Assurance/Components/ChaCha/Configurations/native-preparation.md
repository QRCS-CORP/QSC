# QSA-16 native preparation, not an accepted evidence package

These build observations preceded the native campaign. The later report distinguishes the stream checks from the authenticated record checks.

[Implementation results](../../../../Assurance-Reports/Components/ChaCha.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/ChaCha/Configurations/native-preparation.md)

The new harness executes twelve directly invoked groups using public fixtures, with RFC block, MAC and AEAD known answers and independent stream, MAC and record vectors. The quarter-round check is oracle-only, not an isolated QSC quarter-round test. The three fixed native KAT records supplement 312 planned generated records. The suite covers partitioned stream, incremental MAC, exact in-place standard AEAD and selected synthetic lifecycle cases; it does not exhaust all lifecycle and boundary contracts. Fixed-capacity buffers do not establish exact-allocation safety.

The manual-dispatch workflow contains thirteen planned compiler/backend jobs, with release and instrumented builds, disassembly extraction, GCC static analysis and coverage. Disassembly extraction is not semantic review. Windows uses MSVC scalar ASan only; Linux uses ASan/UBSan and leak detection. The workflow is a preparation draft, not a coordinated campaign launch. Tool patch versions, reference cross-check, native compilation, Windows SIMD and other applicable disciplines remain open. No remote changes were made.

Validation performed locally: Python AST parsing, YAML parse and matrix count, JSON parse, archive integrity. No cryptographic execution or compilation was performed, in accordance with the hosted-only execution policy. The native source is uncompiled and requires preflight against the real QSC headers.
