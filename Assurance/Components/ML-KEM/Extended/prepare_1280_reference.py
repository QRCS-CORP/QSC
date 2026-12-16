"""Generate public extension fixtures using an independent parameterized reference."""
import hashlib
import json
import pathlib
import subprocess
import sys

reference = pathlib.Path(sys.argv[1]).resolve()
out = pathlib.Path(sys.argv[2]).resolve()
rev = "c44e96cbec11ff3a47d83aeed9e6eae988be6e53"
actual = subprocess.check_output(["git","-C",str(reference),"rev-parse","HEAD"],text=True).strip()
assert actual == rev
sys.path.insert(0, str(reference/"src"))
from kyber_py.ml_kem.ml_kem import ML_KEM

# Establish oracle correspondence against the source-pinned official fixtures.
params = {512:(2,3,2,10,4),768:(3,2,2,10,4),1024:(4,2,2,11,5)}
def instance(values):
    return ML_KEM(dict(zip(("k","eta_1","eta_2","du","dv"),values)))

reference_checks = 0
for p, sizes in {512:(800,1632,768),768:(1184,2400,1088),1024:(1568,3168,1568)}.items():
    pklen, sklen, ctlen = sizes
    ref = instance(params[p])
    for op, n, fields in (("keygen",25,(32,32,pklen,sklen)),
                          ("encap",25,(pklen,32,ctlen,32)),
                          ("decap",10,(sklen,ctlen,32))):
        data = (out/f"{p}-{op}.bin").read_bytes()
        assert len(data) == n*sum(fields)
        i = 0
        for _ in range(n):
            row = []
            for size in fields:
                row.append(data[i:i+size])
                i += size
            if op == "keygen":
                assert ref._keygen_internal(row[0],row[1]) == tuple(row[2:])
            elif op == "encap":
                assert ref._encaps_internal(row[0],row[1]) == (row[3],row[2])
            else:
                assert ref._decaps_internal(row[0],row[1]) == row[2]
            reference_checks += 1
assert reference_checks == 180
ref = instance((5,2,2,11,5))
buf = bytearray()
for i in range(16):
    d,z,m = (hashlib.sha256(f"QSA-07A public K5 reference {i} {name}".encode()).digest() for name in ("d","z","m"))
    pk,sk = ref._keygen_internal(d,z)
    ss,ct = ref._encaps_internal(pk,m)
    assert ref._decaps_internal(sk,ct) == ss
    assert (len(pk),len(sk),len(ct),len(ss)) == (1952,3936,1920,32)
    buf.extend(d+z+m+pk+sk+ct+ss)
(out/"kyber1280-reference.bin").write_bytes(buf)
(out/"kyber1280-reference-provenance.json").write_text(json.dumps({
    "reference_repository":"GiacomoPope/kyber-py","revision":rev,
    "reference_calibration_cases":reference_checks,"extension_cases":16,
    "parameters":{"k":5,"eta_1":2,"eta_2":2,"du":11,"dv":5},
    "classification":"QSC-specific extension; not a FIPS 203 parameter set",
    "fixture_sha256":hashlib.sha256(buf).hexdigest(),
    "scope":"Public deterministic correctness comparison; not a security proof"
},indent=2)+"\n")
print("Independent reference calibration: 180 official cases; extension fixtures: 16")
