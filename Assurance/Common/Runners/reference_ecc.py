"""Compare synthetic public test fixtures using Python cryptography/OpenSSL."""
import sys
from pathlib import Path

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, utils, x25519, x448

MESSAGE = b"QSC ECC"

def require(condition, description):
    if not condition:
        raise ValueError(description)

def raw_public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def ec_public(key):
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]

def agreement_prime(records, name, curve):
    a = ec.derive_private_key(2, curve)
    b = ec.derive_private_key(3, curve)
    observed = records[name]
    expected = [ec_public(a), ec_public(b), a.exchange(ec.ECDH(), b.public_key())]
    require(observed == expected, name + " public keys or shared secret mismatch")
    print("PASS QSA-REF-" + name + "-001 public keys and shared secret")

def signature_prime(records, name, curve, digest):
    key = ec.derive_private_key(2, curve)
    public, signed = records[name]
    n = (curve.key_size + 7) // 8
    require(public == ec_public(key), name + " public key mismatch")
    require(len(signed) == 2*n + len(MESSAGE) and signed[2*n:] == MESSAGE, name + " signature framing mismatch")
    sig = utils.encode_dss_signature(int.from_bytes(signed[:n], "big"), int.from_bytes(signed[n:2*n], "big"))
    key.public_key().verify(sig, MESSAGE, ec.ECDSA(digest))
    print("PASS QSA-REF-" + name + "-001 public key and independent signature verification")

def agreement_montgomery(records, name, cls, length):
    a = cls.from_private_bytes(bytes(range(length)))
    b = cls.from_private_bytes(bytes(range(64, 64+length)))
    require(records[name] == [raw_public(a), raw_public(b), a.exchange(b.public_key())], name + " public keys or shared secret mismatch")
    print("PASS QSA-REF-" + name + "-001 public keys and shared secret")

def signature_edwards(records, name, cls, length):
    key = cls.from_private_bytes(bytes(range(length)))
    public, signed = records[name]
    expected = key.sign(MESSAGE)
    require(public == raw_public(key) and signed == expected + MESSAGE, name + " public key or deterministic signature mismatch")
    key.public_key().verify(signed[:len(expected)], MESSAGE)
    print("PASS QSA-REF-" + name.upper() + "-001 public key and deterministic signature")

def main():
    family, logfile = sys.argv[1:3]
    records = {}
    for line in Path(logfile).read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("REF "):
            _, name, *fields = line.split()
            require(name not in records, "Duplicate reference fixture " + name)
            records[name] = [bytes.fromhex(f) for f in fields]
    print("Reference backend:", cryptography.__version__, backend.openssl_version_text())
    if family == "prime":
        require(set(records)=={"ECDH-P256","ECDH-P384","ECDH-P521","ECDSA-P256","ECDSA-P384","ECDSA-P521"}, "Incomplete prime fixture set")
        agreement_prime(records, "ECDH-P256", ec.SECP256R1())
        agreement_prime(records, "ECDH-P384", ec.SECP384R1())
        agreement_prime(records, "ECDH-P521", ec.SECP521R1())
        signature_prime(records, "ECDSA-P256", ec.SECP256R1(), hashes.SHA256())
        signature_prime(records, "ECDSA-P384", ec.SECP384R1(), hashes.SHA384())
        signature_prime(records, "ECDSA-P521", ec.SECP521R1(), hashes.SHA512())
    elif family == "edwards":
        require(set(records)=={"X25519","X448","Ed25519","Ed448"}, "Incomplete Edwards/Montgomery fixture set")
        agreement_montgomery(records, "X25519", x25519.X25519PrivateKey, 32)
        agreement_montgomery(records, "X448", x448.X448PrivateKey, 56)
        signature_edwards(records, "Ed25519", ed25519.Ed25519PrivateKey, 32)
        signature_edwards(records, "Ed448", ed448.Ed448PrivateKey, 57)
    else:
        raise ValueError("Unknown family")
    print("SUMMARY 0 failed")

if __name__ == "__main__":
    main()
