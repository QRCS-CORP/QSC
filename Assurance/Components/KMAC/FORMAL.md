# QSA-01D.2: KMAC timing and formal verification

Source `9f152147ba5cec62b443753dad9df3e1886da880`; GCC 14.2.0 Linux x86-64 scalar. KMAC128/256, KMACXOF128/256 and the QRCS 512 extensions. The retained independent-reference campaign completed 11,092 cases across both builds, with 19/19 functions, 336/339 lines and 385/732 raw branches covered. See [coverage disposition](Evidence/coverage-disposition.json).

| Target | Key | Message | Customization | Output |
|---|---:|---:|---:|---:|
| KMAC128 fixed-output | 32 | 32 | 11 | 32 |
| KMAC256 fixed-output | 32 | 32 | 11 | 32 |
| KMAC512 fixed-output | 32 | 32 | 11 | 32 |
| KMACXOF128 rate-boundary suffix | 32 | 167 | 11 | 169 |
| KMACXOF256 rate-boundary suffix | 32 | 135 | 11 | 137 |
| KMACXOF512 rate-boundary suffix | 32 | 71 | 11 | 73 |
| KMAC256 fragmented, exact bytepads and right-encoding crossing | 131 | 135 | 125 | 273 |
| KMAC256 exact-rate key and customization bytepads | 131 | 0 | 125 | State |

Lengths are bytes and public. Target IDs 001 through 008 correspond to the ordered rows for each engine. The 131-byte key produces a 136-byte bytepad with 5 encoded bytes; the 125-byte customization and four-byte KMAC name produce a 136-byte bytepad including 11 encoded/name bytes. The 135-byte message crosses the rate boundary with the three-byte right_encode(2184) in the fixed-output target. KMACXOF uses right_encode(0); its two-byte suffix crosses the rate boundary for the selected messages.

Dudect compares randomly interleaved fixed-zero and pseudorandom key contents while message and customization contents remain fixed. One million post-warmup measurements, threshold 10, retained raw paired samples and positive/negative controls. CBMC checks exact-sized allocated buffers, arbitrary field contents, fixed public lengths, bound 520 and unwinding assertions; the key-prefix and fragmented targets check the registered position and buffer properties. BINSEC analyzes actual compiled instructions, with independent results and positive/negative controls; the symbolic fields include key, message and customization. The runtime profile disables RTM feature dispatch and checks the captured native runtime target symbols for transactional-memory variants before symbolic execution. Initial execution selects the fixed KMAC256 and exact-rate keyed-prefix targets; the remaining registered targets follow acceptance of the runtime profile.

The three executable identities are retained separately. The scalar parallel fallbacks are covered by the primary reference campaign and compiled instruction inventory; the relational targets cover the selected underlying scalar operations. Shared Keccak evidence is inherited at the same source baseline.

[Primary evidence](https://github.com/QRCS-CORP/QSC/actions/runs/48250534775/artifacts/16258364340).
