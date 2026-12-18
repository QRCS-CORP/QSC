"""QSA-03B deterministic public differential fixtures using independent reference primitives.

The existing generator supplies retained NIST/CEX records. Extended fixtures cover
large GCM and CTR batches, partial blocks, carry boundaries and seeded random cases.
HKDF/HMAC HBA records implement the published message framing independently of QSC.
"""
import hashlib
import hmac
import random
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "Assurance/Components/AES/References"))
import generate as core

SEED = 0x51534103B
LIMIT = 8192


def record(stream, key, iv, aad, msg, expected):
    if len(key) not in (16, 32) or len(iv) > 32 or len(aad) > 256 or len(msg) > LIMIT or len(expected) > LIMIT + 32:
        raise ValueError("Fixture exceeds harness contract")
    stream.write(struct.pack("<4H", len(msg), len(iv), len(aad), len(expected)))
    stream.write(key + iv + aad + msg + expected)


def aes(key, mode, msg):
    op = Cipher(algorithms.AES(key), mode).encryptor()
    return op.update(msg) + op.finalize()


def ctrle(key, iv, msg):
    ctr = int.from_bytes(iv, "little")
    blocks = (len(msg) + 15) // 16
    material = b"".join(((ctr + i) % (1 << 128)).to_bytes(16, "little") for i in range(blocks))
    return bytes(a ^ b for a, b in zip(msg, aes(key, modes.ECB(), material)))


def hba_hkdf(key, iv, aad, msg):
    # Initial message, empty optional customization, independently encoded.
    salt = b"\x01" + b"\x00" * 8 + b"\x01" + b"HBA-RHXH256-HMACSHA2256"
    if len(salt) != 33 or not msg:
        raise ValueError("Unexpected HBA profile")
    prk = hmac.digest(salt, key, "sha256")
    cipherkey = hmac.digest(prk, b"\x01", "sha256")
    mackey = hmac.digest(prk, cipherkey + b"\x02", "sha256")
    ciphertext = ctrle(cipherkey, iv, msg)
    framed = (aad + len(aad).to_bytes(4, "little")) if aad else b""
    framed += iv + ciphertext + (1 + len(msg) + 16 + 8).to_bytes(8, "little")
    return ciphertext + hmac.digest(mackey, framed, "sha256")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("kmac", "hkdf"):
        raise SystemExit("Usage: generate_extended.py kmac|hkdf")
    variant = sys.argv[1]
    core.main()
    rng = random.Random(SEED)
    lengths = (0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129,
               255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 2047, 2048,
               2049, 4095, 4096, 4097, 8191, 8192)
    count = 0
    for bits in (128, 256):
        for mode in ("ecb", "cbcblock", "cbc", "ctrbe", "ctrle", "gcm"):
            cases = list(lengths) + [rng.randrange(LIMIT + 1) for _ in range(96)]
            with Path(f"{mode}{bits}.bin").open("ab") as f:
                for index, size in enumerate(cases):
                    if mode in ("ecb", "cbcblock"):
                        size = max(16, size // 16 * 16)
                    if mode.startswith("ctr") and size == 0:
                        size = 1
                    key = rng.randbytes(bits // 8)
                    msg = rng.randbytes(size)
                    iv = rng.randbytes(16)
                    aad = b""
                    if mode.startswith("ctr") and index % 3 == 0:
                        # Carry between the two 64-bit lanes, and full-width carry.
                        tail = (1 << 64) - 2
                        value = (rng.getrandbits(64) << 64) | tail
                        if index % 2 == 0:
                            value = (1 << 128) - 2
                        iv = value.to_bytes(16, "big" if mode == "ctrbe" else "little")
                    if mode == "ecb":
                        expected = aes(key, modes.ECB(), msg)
                    elif mode == "cbcblock":
                        expected = aes(key, modes.CBC(iv), msg)
                    elif mode == "cbc":
                        pad = 16 - size % 16
                        expected = aes(key, modes.CBC(iv), msg + bytes([pad]) * pad)
                    elif mode == "ctrbe":
                        expected = aes(key, modes.CTR(iv), msg)
                    elif mode == "ctrle":
                        expected = ctrle(key, iv, msg)
                    else:
                        iv = rng.randbytes((8, 12, 16, 32)[index % 4])
                        aad = rng.randbytes((0, 1, 15, 16, 17, 255, 256)[index % 7])
                        expected = AESGCM(key).encrypt(iv, msg, aad)
                    record(f, key, iv, aad, msg, expected)
                    count += 1
    if variant == "hkdf":
        with Path("hba256.bin").open("wb") as f:
            for index, size in enumerate(list(lengths[1:]) + [rng.randrange(1, LIMIT + 1) for _ in range(96)]):
                key = rng.randbytes(32)
                iv = rng.randbytes(16)
                aad = rng.randbytes((0, 1, 15, 16, 17, 255, 256)[index % 7])
                msg = rng.randbytes(size)
                record(f, key, iv, aad, msg, hba_hkdf(key, iv, aad, msg))
                count += 1
    print(f"QSA-03B: {count} extended records; seed={SEED:#x}; HBA={variant}", flush=True)


if __name__ == "__main__":
    main()
