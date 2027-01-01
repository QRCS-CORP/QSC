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

QSA-LEAN-11. Compare new Lean examples with separately encoded byte transcripts.
"""

import hashlib

from witness_keccak import sponge


# NIST cSHAKE samples 1 and 3, KMAC and KMACXOF samples 1 and 4.
SAMPLES = ("https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/"
           "documents/examples/")
NIST = {
    "c128": "c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5",
    "c256": "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd1"
            "64020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c",
    "k128": "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e",
    "k256": "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7"
            "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd",
    "x128": "cd83740bbd92ccc8cf032b1481a0f4460e7ca9dd12b08a0c4031178bacd6ec35",
    "x256": "1755133f1534752aad0748f2c706fb5c784512cab835cd15676b16c0c6647fa9"
            "6faa7af634a0bf8ff6df39374fa00fad9a39e322a7c92065a64eb1fb0801eb2b",
}


def encode_integer(n: int, right: bool = False) -> bytes:
    """Encode a nonnegative integer with its minimal positive big-endian byte width."""
    size = max(1, (n.bit_length() + 7) // 8)
    width = bytes([size])
    digits = n.to_bytes(size, "big")
    return digits + width if right else width + digits


def encode_string(data: bytes) -> bytes:
    """Prefix the bit count of an octet string."""
    return encode_integer(8 * len(data)) + data


def bytepad(data: bytes, rate: int) -> bytes:
    """Prefix the byte rate and extend with the fewest zero bytes to a block boundary."""
    head = encode_integer(rate) + data
    return head + bytes(-len(head) % rate)


def check(lines: list[str]) -> dict:
    """Require one canonical line per label, rejecting extra, missing or duplicate examples."""
    observed = {}
    for line in lines:
        label, sep, value = line.partition(":")
        if not sep or not label or label in observed:
            raise SystemExit("Malformed or duplicate example " + repr(line))
        observed[label] = value

    vectors = []

    def compare(label, mode, rate, data, name, custom, n, key=b""):
        """Construct the pre-sponge message and compare the entire requested output."""
        body = data
        if mode in ("KMAC", "KMACXOF"):
            count = 8 * n if mode == "KMAC" else 0
            body = bytepad(encode_string(key), rate) + data + encode_integer(count, right=True)
        if name or custom:
            body = bytepad(encode_string(name) + encode_string(custom), rate) + body
            suffix = 0x04
        else:
            suffix = 0x1f
        expected = sponge(body, rate, suffix, n)
        if observed.pop(label, None) != expected.hex():
            raise SystemExit("Missing or incorrect Lean example " + label)
        if label in NIST and expected.hex() != NIST[label]:
            raise SystemExit("NIST disagreement for " + label)
        use_hashlib = suffix == 0x1f and rate in (168, 136)
        if use_hashlib:
            reference = hashlib.shake_128 if rate == 168 else hashlib.shake_256
            if expected != reference(data).digest(n):
                raise SystemExit("SHAKE fallback disagreement for " + label)
        vectors.append({"label": label, "mode": mode, "rate": rate, "input_bytes": len(data),
                        "key_bytes": len(key), "name_bytes": len(name), "custom_bytes": len(custom),
                        "transcript_sha256": hashlib.sha256(body).hexdigest(), "suffix": suffix,
                        "output_bytes": n, "output_hex": expected.hex(),
                        "output_sha256": hashlib.sha256(expected).hexdigest(),
                        "nist": label in NIST, "hashlib": use_hashlib})

    data = bytes(range(4))
    key = bytes(range(0x40, 0x60))
    tagged = b"My Tagged Application"
    compare("c128", "cSHAKE", 168, data, b"", b"Email Signature", 32)
    compare("c256", "cSHAKE", 136, data, b"", b"Email Signature", 64)
    compare("k128", "KMAC", 168, data, b"KMAC", b"", 32, key)
    compare("k256", "KMAC", 136, data, b"KMAC", tagged, 64, key)
    compare("x128", "KMACXOF", 168, data, b"KMAC", b"", 32, key)
    compare("x256", "KMACXOF", 136, data, b"KMAC", tagged, 64, key)

    # Empty N and S. Each new request crosses the first output block.
    compare("fallback128", "cSHAKE", 168, bytes(range(5)), b"", b"", 169)
    compare("fallback256", "cSHAKE", 136, bytes(range(5)), b"", b"", 137)
    compare("fallback512", "cSHAKE", 72, bytes(range(5)), b"", b"", 73)

    # Exact and crossing name/customization preambles in QSC's 72-byte extension.
    name = bytes(range(65))
    compare("named512", "cSHAKE", 72, bytes(range(71)), name, b"", 147)
    compare("custom512", "cSHAKE", 72, bytes(range(72)), name, bytes(range(1)), 73)

    # The key preamble fits exactly. The fixed-length trailer is three bytes.
    aligned_key = bytes(range(67))
    compare("k512a", "KMAC", 72, bytes(range(68)), b"KMAC", b"", 64, aligned_key)
    compare("k512b", "KMAC", 72, bytes(range(69)), b"KMAC", b"", 64, aligned_key)
    compare("k512c", "KMAC", 72, bytes(range(70)), b"KMAC", b"", 64, aligned_key)

    # The two-byte XOF trailer completes a rate block. Only output length changes.
    compare("x512a", "KMACXOF", 72, bytes(range(70)), b"KMAC", b"", 73, aligned_key)
    compare("x512b", "KMACXOF", 72, bytes(range(70)), b"KMAC", b"", 147, aligned_key)
    if observed:
        raise SystemExit("Unexpected Lean examples " + repr(sorted(observed)))
    if not vectors[-1]["output_hex"].startswith(vectors[-2]["output_hex"]):
        raise SystemExit("KMACXOF extension prefix mismatch")
    return {"count": len(vectors), "python_count": len(vectors),
            "nist_count": sum(v["nist"] for v in vectors),
            "hashlib_count": sum(v["hashlib"] for v in vectors),
            "method": "Separate Python SP 800-185 framing with the pinned QSA-LEAN-10 reference "
                      "sponge. Six NIST examples and two hashlib SHAKE fallback comparisons.",
            "nist_sources": {SAMPLES + "cSHAKE_samples.pdf": {"c128": 1, "c256": 3},
                             SAMPLES + "KMAC_samples.pdf": {"k128": 1, "k256": 4},
                             SAMPLES + "KMACXOF_samples.pdf": {"x128": 1, "x256": 4}},
            "vectors": vectors}
