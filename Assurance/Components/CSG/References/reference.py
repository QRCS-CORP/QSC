"""Generate public reference fixtures for QSA-06B using Python SHAKE256 and HMAC-SHA512.

CSG reference: SHAKE256 operation framing from the current candidate XDRBG
profile; HCG reference: SP 800-90A Rev. 1 section 10.1.2. These are independently
computed synthetic fixtures, not official NIST vectors or live entropy.
"""
import hashlib
import hmac
import json
import sys
from pathlib import Path

SEED = bytes(range(64))
ADDITIONAL = bytes(range(1, 85))


def xof(first, data, operation, length):
    return hashlib.shake_256(first + data + bytes([85 * operation + len(data)])).digest(length)


def csg_case(seedlen, addlen, outlen):
    data = ADDITIONAL[:addlen]
    value = xof(SEED[:seedlen], data, 0, 64)
    stream = xof(value, data, 2, 64 + outlen)
    first = stream[64:]
    value = xof(stream[:64] + SEED[32:], data, 1, 64)
    second = xof(value, b"", 2, 64 + outlen)[64:]
    return first, second


def mac(key, value):
    return hmac.digest(key, value, "sha512")


def update(key, value, data):
    key = mac(key, value + b"\x00" + data)
    value = mac(key, value)
    if data:
        key = mac(key, value + b"\x01" + data)
        value = mac(key, value)
    return key, value


def generate(key, value, data, length):
    if data:
        key, value = update(key, value, data)
    output = bytearray()
    while len(output) < length:
        value = mac(key, value)
        output.extend(value)
    key, value = update(key, value, data)
    return key, value, bytes(output[:length])


def hcg_case(addlen, outlen):
    data = ADDITIONAL[:addlen]
    key, value = update(bytes(64), b"\x01" * 64, SEED[:48] + data)
    key, value, first = generate(key, value, data, outlen)
    key, value = update(key, value, SEED[32:] + data)
    _, _, second = generate(key, value, b"", outlen)
    return first, second


def c_bytes(data):
    return "{ " + ", ".join(f"0x{x:02X}U" for x in data) + " }"


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().parents[1] / "Harness/generator_qualification.c"
    license_text = source.read_text(encoding="utf-8").split("*/", 1)[0] + "*/"
    lines = [license_text, "", "/*! \\file reference_vectors.h",
             " * \\brief Generated public independent reference fixtures. */",
             "#include <stddef.h>", "#include <stdint.h>",
             "/*! \\brief One CSG reference sequence. */",
             "typedef struct", "{",
             "\tsize_t seedlen; /*!< Seed bytes. */",
             "\tsize_t addlen; /*!< Personalization and additional-input bytes. */",
             "\tsize_t outlen; /*!< Requested output bytes. */",
             "\tuint8_t first[344U]; /*!< First expected output. */",
             "\tuint8_t second[344U]; /*!< Expected output after reseed. */",
             "} csg_vector;",
             "/*! \\brief Public CSG fixture sequence table. */",
             "static const csg_vector csg_vectors[] =", "{"]
    records = []
    for seedlen in (48, 64):
        for addlen in (0, 1, 84):
            for outlen in (1, 71, 72, 73, 136, 344):
                first, second = csg_case(seedlen, addlen, outlen)
                lines.append(f"\t{{ {seedlen}U, {addlen}U, {outlen}U, {c_bytes(first)}, {c_bytes(second)} }},")
                records.append({"component": "CSG", "seedlen": seedlen, "addlen": addlen,
                                "outlen": outlen, "first": first.hex(), "second": second.hex()})
    lines.extend(["};", "/*! \\brief One HCG reference sequence. */", "typedef struct", "{",
                  "\tsize_t addlen; /*!< Personalization and additional-input bytes. */",
                  "\tsize_t outlen; /*!< Requested output bytes. */",
                  "\tuint8_t first[257U]; /*!< First expected output. */",
                  "\tuint8_t second[257U]; /*!< Expected output after reseed. */",
                  "} hcg_vector;",
                  "/*! \\brief Public HCG fixture sequence table. */",
                  "static const hcg_vector hcg_vectors[] =", "{"])
    for addlen in (0, 1, 84):
        for outlen in (1, 63, 64, 65, 128, 257):
            first, second = hcg_case(addlen, outlen)
            lines.append(f"\t{{ {addlen}U, {outlen}U, {c_bytes(first)}, {c_bytes(second)} }},")
            records.append({"component": "HCG", "addlen": addlen, "outlen": outlen,
                            "first": first.hex(), "second": second.hex()})
    lines.extend(["};", ""])
    (out / "reference_vectors.h").write_text("\n".join(lines), encoding="utf-8")
    (out / "reference_vectors.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    print("CSG: 36 sequences; HCG: 18 sequences; two output comparisons per sequence.")


if __name__ == "__main__":
    main()
