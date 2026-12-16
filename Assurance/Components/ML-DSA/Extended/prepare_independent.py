"""Generate independent public ML-DSA fixtures with a pinned reference."""
import hashlib
import json
import pathlib
import struct
import subprocess
import sys

ref=pathlib.Path(sys.argv[1]).resolve()
out=pathlib.Path(sys.argv[2]).resolve()
rev="9a462683e14f00bfde14e7c885569b52253cabc8"
assert subprocess.check_output(["git","-C",str(ref),"rev-parse","HEAD"],text=True).strip()==rev
sys.path.insert(0,str(ref/"src"))
from dilithium_py.ml_dsa.default_parameters import ML_DSA_44, ML_DSA_65, ML_DSA_87

def public_bytes(p,i,label,n):
    return hashlib.shake_256(f"QSA-08A independent public fixture {p} {i} {label}".encode()).digest(n)

def pack_message(m,ctx):
    return struct.pack("<II",len(m),len(ctx))+m+ctx

groups=[]
calibration=0
for p,inst,pklen,sklen,siglen in ((44,ML_DSA_44,1312,2560,2420),(65,ML_DSA_65,1952,4032,3309),(87,ML_DSA_87,2592,4896,4627)):
    # Calibrate one case per applicable NIST operation and signing mode.
    for op in ("keyGen","sigGen","sigVer"):
        folder=out/"references"/f"ML-DSA-{op}-FIPS204"
        prompt=json.loads((folder/"prompt.json").read_text())
        expected=json.loads((folder/"expectedResults.json").read_text())
        outputs={g["tgId"]:g for g in expected["testGroups"]}
        for g in prompt["testGroups"]:
            if g["parameterSet"]!=f"ML-DSA-{p}" or (op!="keyGen" and (g["signatureInterface"]!="external" or g["preHash"]!="pure")):
                continue
            t=g["tests"][0]
            row={**t,**next(x for x in outputs[g["tgId"]]["tests"] if x["tcId"]==t["tcId"])}
            b=lambda k:bytes.fromhex(row[k])
            if op=="keyGen":
                assert inst.key_derive(b("seed"))==(b("pk"),b("sk"))
            elif op=="sigGen":
                m=b("message"); ctx=b("context")
                rnd=bytes(32) if g["deterministic"] else b("rnd")
                assert inst._sign_internal(b("sk"),bytes([0,len(ctx)])+ctx+m,rnd)==b("signature")
            else:
                assert inst.verify(b("pk"),b("message"),b("signature"),b("context"))==row["testPassed"]
            calibration+=1
    keys=[]
    rows=bytearray()
    for i in range(25):
        seed=public_bytes(p,i,"seed",32)
        pk,sk=inst.key_derive(seed)
        assert (len(pk),len(sk))==(pklen,sklen)
        rows.extend(seed+pk+sk)
        keys.append((pk,sk))
    fixtures={"keygen":rows}
    verify=bytearray()
    for mode in ("det","hedged"):
        rows=bytearray()
        for i in range(15):
            pk,sk=keys[i]
            m=public_bytes(p,i,"message",i*17)
            ctx=public_bytes(p,i,"context",255 if i==14 else i)
            rnd=bytes(32) if mode=="det" else public_bytes(p,i,"rnd",32)
            sig=inst._sign_internal(sk,bytes([0,len(ctx)])+ctx+m,rnd)
            assert len(sig)==siglen and inst.verify(pk,m,sig,ctx)
            rows.extend(pack_message(m,ctx)+sk+rnd+sig)
            if mode=="det":
                if i%2:
                    sig=bytes([sig[0]^1])+sig[1:]
                accepted=inst.verify(pk,m,sig,ctx)
                assert accepted==(i%2==0)
                verify.extend(pack_message(m,ctx)+pk+sig+bytes([int(accepted)]))
        fixtures["sign-"+mode]=rows
    fixtures["verify"]=verify
    for op,data in fixtures.items():
        dest=out/f"{p}-{op}.bin"
        dest.write_bytes(data)
        groups.append(dict(parameter=p,operation=op,count=25 if op=="keygen" else 15,file=dest.name,sha256=hashlib.sha256(data).hexdigest()))
assert calibration==12 and sum(g["count"] for g in groups)==210
(out/"independent-provenance.json").write_text(json.dumps(dict(revision=rev,reference="dilithium-py",calibration_cases=calibration,groups=groups),indent=2)+"\n")
print("Independent reference: 12 calibration cases; 210 newly generated public cases")
