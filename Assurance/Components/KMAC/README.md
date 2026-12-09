# QSA-01D: KMAC scalar qualification

Source `9f152147ba5cec62b443753dad9df3e1886da880`, GCC 14.2.0, Linux x86-64 scalar. KMAC128/256 and KMACXOF128/256 implement SP 800-185; KMAC512 and KMACXOF512 use the QRCS 72-byte-rate extension. The common Keccak permutation, lifecycle and translation-unit static-analysis evidence is inherited from QSA-01A. Unresolved SHAKE and cSHAKE binary qualification is tracked independently.

The independent reference implements encode_string, bytepad, left_encode, right_encode, fixed-output KMAC and KMACXOF with the qualified independent lane-indexed Keccak permutation. NIST KMAC samples 1 and 4 are checked in the reference and in two direct QSC tests. For every profile the 28 message/key/customization length tuples include empty fields, byte/lane and rate boundaries, key and customization bytepad boundaries, right-encoding boundary crossings, 31/32 and 8191/8192-byte length-encoding transitions. The 11 output lengths span empty, partial, full and multiple rate blocks; fixed MAC references bind the requested output length, while XOF references use right_encode(0). The eight independent lane fixtures vary each field.

Six named matrix tests per profile: one-shot fixed KMAC, full update, fragmented update, one-shot KMACXOF, x4 scalar fallback and x8 scalar fallback. Each compares all selected lanes, and zero-length calls verify the output sentinel. The register contains 20 named groups and 5546 operation cases per build (including two NIST cases), 11092 across release and ASan/UBSan/LSan. Empty keys and short tags are boundary-test inputs, not production parameter recommendations.

The primary workflow retains functional results, coverage, disassembly and executable identities. Formal and timing qualification follow primary evidence acceptance. Accelerated backends follow separate profiles.

Reference: [NIST SP 800-185](https://doi.org/10.6028/NIST.SP.800-185).
