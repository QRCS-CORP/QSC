"""Prepare source-pinned public NIST ACVP vectors for QSA-07A."""
import hashlib
import json
import pathlib
import sys
import urllib.request

REV = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BLOBS = {
    "ML-KEM-keyGen-FIPS203/prompt.json": "4ac096d383c99a5c18dd34a913e0b752385225bf",
    "ML-KEM-keyGen-FIPS203/expectedResults.json": "3fe5231fd27b789f4600a8c5c728ab9b0fd56305",
    "ML-KEM-encapDecap-FIPS203/prompt.json": "2e6814300bb3b9130a2e3463a26ccab65c1b84e1",
    "ML-KEM-encapDecap-FIPS203/expectedResults.json": "59638619edc66321fac4c3aca324c1d670052f8b",
}
SIZES = {512: (800, 1632, 768), 768: (1184, 2400, 1088), 1024: (1568, 3168, 1568)}
out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
docs = {}
provenance = []
for path, expected in BLOBS.items():
    url = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{REV}/gen-val/json-files/{path}"
    with urllib.request.urlopen(url, timeout=90) as response:
        data = response.read()
    blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    if blob != expected:
        raise ValueError(f"Unexpected Git blob: {path}")
    dest = out / "references" / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    docs[path] = json.loads(data)
    provenance.append(dict(path=path, url=url, git_blob=blob, sha256=hashlib.sha256(data).hexdigest()))
groups = []
for family in ("ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203"):
    prompt = docs[family + "/prompt.json"]
    expected = docs[family + "/expectedResults.json"]
    outputs = {g["tgId"]: g for g in expected["testGroups"]}
    for g in prompt["testGroups"]:
        p = int(g["parameterSet"].split("-")[-1])
        pk, sk, ct = SIZES[p]
        name, fields = {
            "keygen": ("keygen", [("d",32),("z",32),("ek",pk),("dk",sk)]),
            "encapsulation": ("encap", [("ek",pk),("m",32),("c",ct),("k",32)]),
            "decapsulation": ("decap", [("dk",sk),("c",ct),("k",32)]),
            "encapsulationKeyCheck": ("ekcheck", [("ek",pk),("testPassed",1)]),
            "decapsulationKeyCheck": ("dkcheck", [("dk",sk),("testPassed",1)]),
        }[g.get("function","keygen")]
        expected_tests = {t["tcId"]:t for t in outputs[g["tgId"]]["tests"]}
        if set(expected_tests) != {t["tcId"] for t in g["tests"]}:
            raise ValueError("Test identity mismatch")
        data = bytearray()
        for t in g["tests"]:
            fields_all = {**t, **expected_tests[t["tcId"]]}
            for field, size in fields:
                value = fields_all[field]
                b = bytes([int(value)]) if field == "testPassed" else bytes.fromhex(value)
                if len(b) != size:
                    raise ValueError((p, name, t["tcId"], field, len(b)))
                data.extend(b)
        count = 25 if name in ("keygen","encap") else 10
        if len(g["tests"]) != count:
            raise ValueError("Unexpected vector count")
        file = out / f"{p}-{name}.bin"
        file.write_bytes(data)
        groups.append(dict(parameter=p, operation=name, group=g["tgId"], test_ids=list(expected_tests), count=count, file=file.name, sha256=hashlib.sha256(data).hexdigest()))
assert len(groups) == 15 and sum(g["count"] for g in groups) == 240
(out / "vector-provenance.json").write_text(json.dumps(dict(revision=REV, sources=provenance, groups=groups), indent=2)+"\n")
