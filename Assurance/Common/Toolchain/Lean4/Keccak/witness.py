"""
/* 2020-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

QSA-LEAN-10. Compare the Lean byte examples with independently calculated outputs.
"""

import hashlib
import struct


def rotate(word, distance):
    """Rotate one unsigned 64-bit lane left."""
    distance %= 64
    return ((word << distance) | (word >> (64 - distance))) & 0xffffffffffffffff


def permute(state):
    """Compute Keccak-f[1600] on 200 bytes in little-endian lane order."""
    a = list(struct.unpack("<25Q", state))
    lfsr = 1
    for _ in range(24):
        # Theta. Form every column parity before changing the state.
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        for x in range(5):
            d = c[(x - 1) % 5] ^ rotate(c[(x + 1) % 5], 1)
            for i in range(x, 25, 5):
                a[i] ^= d

        # Rho and pi. Walk the nonzero orbit and scatter each rotated lane forward.
        b = [0] * 25
        b[0] = a[0]
        x, y = 1, 0
        for t in range(1, 25):
            source = a[x + 5 * y]
            x, y = y, (2 * x + 3 * y) % 5
            b[x + 5 * y] = rotate(source, t * (t + 1) // 2)

        # Chi. Read only the row before substitution.
        for base in range(0, 25, 5):
            row = b[base:base + 5]
            for x in range(5):
                a[base + x] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])

        # Iota. Generate the seven selected bits per round from one continuous LFSR.
        for j in range(7):
            if lfsr & 1:
                a[0] ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) & 0xff) ^ (0x71 if lfsr & 0x80 else 0)
    return struct.pack("<25Q", *a)


def sponge(message, rate, suffix, length):
    """Absorb a byte message with a SHA3 or SHAKE suffix and return length bytes."""
    padded = bytearray(message)
    padded.append(suffix)
    padded.extend(bytes(-len(padded) % rate))
    padded[-1] |= 0x80
    state = bytearray(200)
    for base in range(0, len(padded), rate):
        for i in range(rate):
            state[i] ^= padded[base + i]
        state[:] = permute(state)
    output = state[:rate]
    while len(output) < length:
        state = permute(state)
        output.extend(state[:rate])
    return bytes(output[:length])


def check(lines: list[str]) -> dict:
    """Require every expected Lean output exactly once and retain its verified bytes."""
    observed = {}
    for line in lines:
        label, sep, value = line.partition(":")
        if not sep or not label or label in observed:
            raise SystemExit("Malformed or duplicate example " + repr(line))
        observed[label] = value

    vectors = []

    def compare(label, message, expected, standard=None):
        if observed.pop(label, None) != expected.hex():
            raise SystemExit("Missing or incorrect Lean example " + label)
        if standard is not None and standard != expected:
            raise SystemExit("hashlib disagreement for " + label)
        vectors.append({"label": label, "input_bytes": len(message), "output_bytes": len(expected),
                        "output_hex": expected.hex(), "output_sha256": hashlib.sha256(expected).hexdigest(),
                        "hashlib": standard is not None})

    def profile(name, rate, digest=None, standard=True):
        """Check the single-byte padding boundary and a complete message block."""
        suffix = 0x1f if digest is None else 0x06
        length = 2 * rate + 3 if digest is None else digest
        for size in (rate - 1, rate):
            message = bytes(range(size))
            expected = sponge(message, rate, suffix, length)
            reference = None
            if standard:
                h = hashlib.new(name, message)
                reference = h.digest(length) if digest is None else h.digest()
            compare(f"{name}_{size}", message, expected, reference)

    compare("zero", bytes(200), permute(bytes(200)))
    profile("sha3_224", 144, 28)
    profile("sha3_256", 136, 32)
    profile("sha3_384", 104, 48)
    profile("sha3_512", 72, 64)
    profile("sha3_128", 168, 16, standard=False)
    profile("shake_128", 168)
    profile("shake_256", 136)
    profile("shake_512", 72, standard=False)
    if observed:
        raise SystemExit("Unexpected Lean examples " + repr(sorted(observed)))
    return {"count": len(vectors), "python_count": len(vectors),
            "hashlib_count": sum(v["hashlib"] for v in vectors),
            "method": "Independent Python Keccak-f[1600] with rho orbit, forward pi and LFSR iota. "
                      "The six FIPS 202 profiles also use hashlib.",
            "inputs": "200 zero bytes for the permutation. Ascending bytes from zero for each sponge.",
            "vectors": vectors}
