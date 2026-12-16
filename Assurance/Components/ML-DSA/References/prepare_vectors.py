"""Prepare exact public FIPS 204 fixture records and retain provenance."""
import hashlib
import json
import pathlib
import struct
import sys
import urllib.request

REV = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BLOBS = {
    "keyGen": ("c26a23ea20906da1d8de3722f0a0058af8b56797", "12bb207f4000ce5476d26ac04d80acc4f358c47c"),
    "sigGen": ("eb628519843d3670d29df0b6344e4c0643eaae55", "b433c5833c5cdc9172b8198bde1be902e0d60bbc"),
    "sigVer": ("1422a45a43c956461c7a7284ac0d97407c757846", "9feb76ef191f386e4dc9b255219e5db2cf389159"),
}
SIZES = {44:(1312,2560,2420),65:(1952,4032,3309),87:(2592,4896,4627)}
out = pathlib.Path(sys.argv[1]).resolve()
out.mkdir(parents=True, exist_ok=True)
provenance = []
groups = []
excluded = []
for op, blobs in BLOBS.items():
    docs = []
    for name, expected in zip(("prompt.json","expectedResults.json"),blobs):
        path = f"ML-DSA-{op}-FIPS204/{name}"
        url = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{REV}/gen-val/json-files/{path}"
        with urllib.request.urlopen(url,timeout=90) as response:
            data = response.read()
        blob = hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()
        if blob != expected:
            raise ValueError(f"Unexpected source blob {path}")
        dest = out/"references"/path
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(data)
        docs.append(json.loads(data))
        provenance.append(dict(path=path,url=url,git_blob=blob,sha256=hashlib.sha256(data).hexdigest()))
    outputs = {g["tgId"]:g for g in docs[1]["testGroups"]}
    for g in docs[0]["testGroups"]:
        p = int(g["parameterSet"].split("-")[-1])
        pk,sk,sig = SIZES[p]
        if op != "keyGen" and (g["signatureInterface"]!="external" or g["preHash"]!="pure"):
            excluded.append(dict(operation=op,group=g["tgId"],count=len(g["tests"]),reason="Prehash or internal interface not exposed by native pure-message API"))
            continue
        expected = {t["tcId"]:t for t in outputs[g["tgId"]]["tests"]}
        assert set(expected)=={t["tcId"] for t in g["tests"]}
        rows=bytearray()
        suffix = "keygen" if op=="keyGen" else "verify" if op=="sigVer" else ("sign-det" if g["deterministic"] else "sign-hedged")
        for t in g["tests"]:
            row={**t,**expected[t["tcId"]]}
            def field(name,size):
                v=bytes.fromhex(row[name])
                assert len(v)==size,(name,len(v),size)
                return v
            if op=="keyGen":
                rows.extend(field("seed",32)+field("pk",pk)+field("sk",sk))
            else:
                m=bytes.fromhex(row["message"])
                ctx=bytes.fromhex(row["context"])
                assert len(m)<=8192 and len(ctx)<=255
                rows.extend(struct.pack("<II",len(m),len(ctx))+m+ctx)
                if op=="sigGen":
                    rows.extend(field("sk",sk)+(bytes(32) if g["deterministic"] else field("rnd",32))+field("signature",sig))
                else:
                    rows.extend(field("pk",pk)+field("signature",sig)+bytes([int(row["testPassed"])]))
        assert len(g["tests"])==(25 if op=="keyGen" else 15)
        name=f"{p}-{suffix}.bin"
        (out/name).write_bytes(rows)
        groups.append(dict(parameter=p,operation=suffix,group=g["tgId"],case_ids=list(expected),count=len(expected),file=name,sha256=hashlib.sha256(rows).hexdigest()))
assert len(groups)==12 and sum(g["count"] for g in groups)==210
(out/"vector-provenance.json").write_text(json.dumps(dict(revision=REV,sources=provenance,groups=groups,excluded=excluded),indent=2)+"\n")
