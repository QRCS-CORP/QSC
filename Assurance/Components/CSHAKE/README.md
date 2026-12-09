# QSA-01C: cSHAKE scalar qualification

Source revision `9f152147ba5cec62b443753dad9df3e1886da880`, GCC 14.2.0 Linux x86-64 scalar. cSHAKE128 and cSHAKE256 implement SP 800-185. cSHAKE512 is the QRCS 72-byte-rate extension. The shared Keccak permutation and lifecycle qualification from QSA-01A applies to this source baseline.

The independent reference implements left_encode, encode_string, bytepad, domain selection and squeezing. It checks published NIST sample outputs and cross-checks empty-name/empty-customization equivalence to hashlib SHAKE128/256. The QRCS direct-state update is modeled separately, in accordance with its documented API, not as an incremental SP 800-185 message update.

Each rate has 14 message lengths, 18 name/customization length pairs, and 11 output lengths, including exact rate and bytepad boundaries, bit-length encoding transitions and multi-block fields. The one-shot matrix has 2772 cases per rate; block continuation has 252; direct-state update has 14. Nine named groups, 9114 cases per build, 18228 across release and ASan/UBSan/LSan. All lengths are public.

The selected coverage and binary inventory include the six cSHAKE APIs, custom absorption and buffered update. Operation-specific timing and formal verification follow acceptance of primary evidence. SHAKE binary verification remains tracked separately.

Reference: [NIST SP 800-185](https://doi.org/10.6028/NIST.SP.800-185).
