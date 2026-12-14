"""Independent, deterministic QSA-02 fixtures; no QSC calls."""
import hashlib
import hmac
import json
import ssl
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[2]
LENGTHS = (0, 1, 3, 7, 31, 32, 55, 56, 57, 63, 64, 65, 111, 112, 113,
           127, 128, 129, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 4096)
RFC = {
    "rfc4231_256": "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    "rfc4231_384": "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
    "rfc4231_512": "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                    "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
    "rfc5869_prk": "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
    "rfc5869_okm": "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
}
ABC = {
    256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    384: "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    512: "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
         "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
}

def fixture(n, factor, offset):
    return bytes((i * factor + offset) & 255 for i in range(n))

def expand(name, prk, info, length):
    result = bytearray()
    prev = b""
    for i in range(1, (length + len(prk) - 1) // len(prk) + 1):
        prev = hmac.digest(prk, prev + info + bytes([i]), name)
        result.extend(prev)
    return bytes(result[:length])

def initializer(value, depth=0):
    if isinstance(value, bytes):
        lines = [", ".join(f"0x{x:02X}U" for x in value[i:i+16])
                 for i in range(0, len(value), 16)]
        return "{\n" + ",\n".join("\t" * (depth+1) + line for line in lines) + "\n" + "\t"*depth + "}"
    return "{\n" + ",\n".join("\t"*(depth+1)+initializer(x, depth+1) for x in value) + "\n" + "\t"*depth + "}"

def array(name, dims, value):
    return "/*! \\brief Independent public reference fixture " + name + ". */\nstatic const uint8_t " + name + "".join(f"[{n}U]" for n in dims) + " = " + initializer(value) + ";\n\n"

def sizes(name, values):
    return "/*! \\brief Public byte lengths for " + name + ". */\nstatic const size_t " + name + "[] = { " + ", ".join(f"{v}U" for v in values) + " };\n\n"

def main():
    out = Path(sys.argv[1]).resolve()
    src = (ROOT / "Source/QSC/sha2.h").read_text()
    license_text = src[:src.index("*/")+2]
    header = license_text + "\n\n/*! \\file qsa02_vectors.h\n * \\brief Generated independent public reference fixtures.\n */\n"
    header += "/*! \\brief Generated fixture include guard. */\n#ifndef QSA02_VECTORS_H\n#define QSA02_VECTORS_H\n#include <stdint.h>\n#include <stddef.h>\n\n"
    header += sizes("sha_lengths", LENGTHS)
    msg = fixture(max(LENGTHS), 29, 7)
    key = fixture(257, 13, 11)
    salt = fixture(129, 17, 5)
    info = fixture(41, 7, 3)
    metrics = {}
    for bits in (256, 384, 512):
        name = f"sha{bits}"
        d = bits // 8
        rate = 64 if bits == 256 else 128
        abc = bytes.fromhex(ABC[bits])
        assert hashlib.new(name, b"abc").digest() == abc
        header += array(name+"_abc", [d], abc)
        header += array(name+"_expected", [len(LENGTHS), d],
                        [hashlib.new(name, msg[:n]).digest() for n in LENGTHS])
        keys = (0, 1, d, rate-1, rate, rate+1, 2*rate, 257)
        header += sizes(f"hmac{bits}_key_lengths", keys)
        header += array(f"hmac{bits}_expected", [len(keys), len(LENGTHS), d],
                        [[hmac.digest(key[:k], msg[:n], name) for n in LENGTHS] for k in keys])
        rfc = bytes.fromhex(RFC[f"rfc4231_{bits}"])
        assert hmac.digest(b"\x0b"*20, b"Hi There", name) == rfc
        header += array(f"rfc4231_{bits}", [d], rfc)
        prks = [hmac.digest(s or bytes(d), key[:37], name) for s in (b"", salt)]
        header += array(f"hkdf{bits}_prk", [2,d], prks)
        header += array(f"hkdf{bits}_okm", [2,2,255*d],
                        [[expand(name, p, i, 255*d) for i in (b"", info)] for p in prks])
        derived, macs = [], []
        for pw, sa in ((b"",b""),(key[:37],salt)):
            kd, ma = [], []
            for it in (1,2,17):
                ks = [hashlib.pbkdf2_hmac(name,pw,sa,it,n) for n in (1,d,64)]
                kd.append([k.ljust(64,b"\0") for k in ks])
                ma.append([hmac.digest(k,msg[:257],name) for k in ks])
            derived.append(kd)
            macs.append(ma)
        header += array(f"pbmac{bits}_keys", [2,3,3,64], derived)
        header += array(f"pbmac{bits}_macs", [2,3,3,d], macs)
        metrics[name] = {"digest_message_lengths":len(LENGTHS),"hmac_key_lengths":len(keys),
                         "hmac_reference_pairs":len(keys)*len(LENGTHS),"hkdf_extract_cases":2,
                         "hkdf_expand_lengths_per_salt_info_pair":8,"pbmac1_parameter_sets":18}
    rp = bytes.fromhex(RFC["rfc5869_prk"])
    ro = bytes.fromhex(RFC["rfc5869_okm"])
    assert hmac.digest(bytes(range(13)), b"\x0b"*22, "sha256") == rp
    assert expand("sha256",rp,bytes(range(0xf0,0xfa)),42) == ro
    header += array("rfc5869_prk",[32],rp) + array("rfc5869_okm",[42],ro)
    header += "#endif\n"
    (out/"qsa02_vectors.h").write_text(header)
    (out/"reference.json").write_text(json.dumps({"python":sys.version,"openssl":ssl.OPENSSL_VERSION,
        "published_vectors":{"RFC4231_case_1":3,"RFC5869_case_1":2,"FIPS1804_abc":3},
        "independent_reference":"Python hashlib/hmac, PBKDF2 and RFC5869 expansion",
        "fixture":"deterministic affine byte sequences; no secret or production inputs",
        "metrics":metrics},indent=2)+"\n")

if __name__ == "__main__":
    main()
