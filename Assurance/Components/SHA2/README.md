# SHA-2 family assurance | QSA-02

**Status: campaign preparation; implementation qualification results pending collective review.**

QSC implements the SHA-256, SHA-384 and SHA-512 digest functions, HMAC, HKDF and PBMAC1 with PBKDF2-HMAC. The qualification programme evaluates the exact implementations at the frozen [source baseline](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46). The family is evaluated together to avoid repeating qualification of shared compression code.

## Component discovery

- [SHA-2](#sha-2): digest and compression, padding, streaming and disposal.
- [HMAC](#hmac): key normalization, authentication and lifecycle.
- [HKDF](#hkdf): extract and expand, salt/info, output lengths and counters.
- [PBMAC1](#pbmac1): password-based key derivation, authentication, verification and rejection.

### SHA-2
Standardized SHA-256/384/512 per FIPS 180-4. The harness compares one-shot and incremental results and explicit compression of a padded published message; covers the 55/56 and 111/112 padding transitions, block edges and multi-block input.

### HMAC
SHA-256/384/512 keyed authentication per RFC 2104 and RFC 4231. The reference matrix varies key length around the corresponding hash block size, and checks digest agreement, streaming and disposal.

### HKDF
RFC 5869 extract and expand with SHA-256/384/512; absent and nonempty salt/info, maximum 255 digest blocks, zero-length output and oversized/undersized output contracts.

### PBMAC1
PBKDF2-HMAC plus HMAC using the supported SHA-2 hashes; explicit/default derived key lengths, iteration counts, full-length tag verification, wrong-tag and wrong-length rejection. The reference implementation uses independent Python PBKDF2 and HMAC. The construction is specified by RFC 8018 and RFC 9879 for applicable profiles. X.509 encoding/integration is outside this campaign.

## Method and reproduction

[Campaign configuration](Configurations/campaign.json) · [Reference generator](References/reference.py) · [Functional harness](Harness/sha2_qualification.c) · [Compiler/ISA runner](Runners/qualify.py) · [Timing runner](Runners/timing.py) · [Formal configuration](Configurations/formal.json) · [Fuzz runner](Runners/dynamic.py) · [Performance runner](Runners/performance.py).

The workflow uses GitHub-hosted runners, retains compiler/environment records, exact commands, logs, generated vectors, binaries/disassembly, formal results, timing traces and SHA-256 integrity manifests. The functional harness invokes its named test groups directly. Backend feature gates prevent unavailable CPU profiles from being counted as successful scalar substitutes.

The timing screens distinguish fixed public lengths from variable key bytes; controls establish measurement sensitivity and stability. CBMC covers selected output-rejection and state-disposal contracts. BINSEC targets selected scalar compression and HMAC paths. Extraction of a disassembly is not semantic review; no universal timing or formal claim follows from the planned tests.

## Standards and dependencies

[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) · [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) · [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) · [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) · [RFC 9879](https://www.rfc-editor.org/rfc/rfc9879).

QSA-13A owns memory and integer utility qualification. This campaign records the dependency identity but does not inherit unaccepted claims. The catalogue, shared integrity manifest and component acceptance are reserved for final evidence reconciliation.

[Main assurance catalogue](../../README.md)
