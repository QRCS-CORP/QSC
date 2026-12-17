"""Select and freeze public FIPS 205 SHAKE fixture records for native qualification."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import time
import urllib.request

REV = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BLOBS = {
    "keyGen": ("61c63ac44f5bc016b7ee72d30ab99df5fce71d53", "cdf0e928821ded5f7886abb00874a12318f63da2"),
    "sigGen": ("8509e4f99b526e57d3d86fcebf0ba45b2412ff64", "3858421eacd65b5c71d22c57f343aaf6b0adcdda"),
    "sigVer": ("185b8cba519cabe418998124bc3b1f18dfb6e839", "b076938898379fb81a2ffcd218f681ee6a9f5419"),
}
SETS = {"128s":(16,7856),"128f":(16,17088),"192s":(24,16224),"192f":(24,35664),"256s":(32,29792),"256f":(32,49856)}
ALGORITHMS = {"SHA2256":1,"SHA256":1,"SHA2512":2,"SHA512":2,"SHAKE128":3,"SHAKE256":4}

def fail(message):
    raise RuntimeError(message)

def require(condition, message):
    if not condition:
        fail(message)

def blob_bytes(url, expected):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url,timeout=120) as response:
                data=response.read()
            break
        except OSError:
            if attempt==2:raise
            time.sleep(2**attempt)
    require(hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()==expected,"Unexpected reference blob")
    return data

def hex_field(row,name,size=None):
    value=bytes.fromhex(row[name])
    require(size is None or len(value)==size,f"{name} has unexpected size")
    return value

def algorithm(group,row):
    if str(group.get("preHash","")).lower()=="pure":return 0
    name=row.get("hashAlg",group.get("hashAlg",row.get("hashAlgorithm",group.get("hashAlgorithm",""))))
    return ALGORITHMS.get("".join(c for c in str(name).upper() if c.isalnum()))

def main():
    out=Path(sys.argv[1]).resolve()
    out.mkdir(parents=True,exist_ok=False)
    sources=[]
    selected={}
    excluded=[]
    records={p:{"keygen":[],"sign":[],"verify":[]} for p in SETS}
    for op,blobs in BLOBS.items():
        docs=[]
        for name,expected in zip(("prompt.json","expectedResults.json"),blobs):
            path=f"SLH-DSA-{op}-FIPS205/{name}"
            url=f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{REV}/gen-val/json-files/{path}"
            data=blob_bytes(url,expected)
            sources.append(dict(path=path,url=url,git_blob=expected,sha256=hashlib.sha256(data).hexdigest(),size=len(data)))
            docs.append(json.loads(data))
        groups={g["tgId"]:{c["tcId"]:c for c in g["tests"]} for g in docs[1]["testGroups"]}
        for g in docs[0]["testGroups"]:
            param=g["parameterSet"]
            if not param.startswith("SLH-DSA-SHAKE-"):continue
            p=param.split("-")[-1]
            if p not in SETS:continue
            n,siglen=SETS[p]
            if op!="keyGen" and g.get("signatureInterface")!="external":
                excluded.append(dict(operation=op,parameter=p,group=g["tgId"],reason="Internal interface outside public API"));continue
            for row in g["tests"]:
                tc=row["tcId"];expected=groups[g["tgId"]][tc]
                if op=="keyGen":
                    k=(p,"keygen")
                    if selected.get(k,0)>=2:continue
                    raw=struct.pack("<I",tc)+b"".join(hex_field(row,x,n) for x in ("skSeed","skPrf","pkSeed"))+hex_field(expected,"pk",2*n)+hex_field(expected,"sk",4*n)
                    kind="keygen";alg=None;det=None;valid=None
                else:
                    alg=algorithm(g,row)
                    if alg is None:continue
                    message=hex_field(row,"message")
                    context=bytes.fromhex(row.get("context",""))
                    if len(message)>8192 or len(context)>255:continue
                    if op=="sigGen":
                        det=bool(g.get("deterministic"));valid=None
                        k=(p,"sign",alg,det)
                        if selected.get(k,0)>=1:continue
                        if not det:
                            rv=next((row[x] for x in ("additionalRandomness","randomness","optRand","optrand") if x in row),None)
                            require(rv is not None,f"Randomized fixture missing randomizer for {p} case {tc}; fields {list(row)}")
                            rnd=bytes.fromhex(rv)
                            require(len(rnd)==n,"Randomizer size mismatch")
                        else:rnd=bytes(n)
                        raw=struct.pack("<5I",tc,alg,det,len(message),len(context))+hex_field(row,"sk",4*n)+rnd+message+context+hex_field(expected,"signature",siglen)
                        kind="sign"
                    else:
                        det=None;valid=expected["testPassed"]
                        require(isinstance(valid,bool),"Verification result type mismatch")
                        signature=hex_field(row,"signature")
                        if len(signature)!=siglen:continue
                        k=(p,"verify",alg,valid)
                        if selected.get(k,0)>=1:continue
                        raw=struct.pack("<5I",tc,alg,valid,len(message),len(context))+hex_field(row,"pk",2*n)+message+context+signature
                        kind="verify"
                policy=(alg in (1,3) and n>16)
                records[p][kind].append((raw,dict(tcId=tc,tgId=g["tgId"],algorithm=alg,deterministic=det,
                                                 corpus_expected_valid=valid,expected_qsc_outcome="policy_rejection" if policy else "corpus_agreement")))
                selected[k]=selected.get(k,0)+1
    manifest={}
    for p,groups in records.items():
        dest=out/p;dest.mkdir()
        manifest[p]={}
        for kind,rows in groups.items():
            require(bool(rows),f"Missing {p} {kind}")
            data=struct.pack("<I",len(rows))+b"".join(row[0] for row in rows)
            (dest/f"{kind}.bin").write_bytes(data)
            manifest[p][kind]=dict(count=len(rows),sha256=hashlib.sha256(data).hexdigest(),cases=[row[1] for row in rows])
        require(selected.get((p,"sign",0,True),0)>0,f"Missing deterministic pure signature {p}")
        require(selected.get((p,"verify",0,True),0)>0 and selected.get((p,"verify",0,False),0)>0,f"Missing pure decision group {p}")
    report=dict(revision=REV,sources=sources,fixtures=manifest,exclusions=excluded,
                scope="Bounded representative sample per SHAKE profile, mode and prehash algorithm; SHA-256 and SHAKE128 fixtures for category 3/5 require explicit policy rejection under FIPS 205 section 10.2.2; internal interfaces, SHA2 profiles, unsupported prehash algorithms and over-bound messages excluded.")
    (out/"fixture-provenance.json").write_text(json.dumps(report,indent=2)+"\n")
    (out/"SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out).as_posix()}\n" for p in sorted(out.rglob("*")) if p.is_file() and p.name!="SHA256SUMS"))
    print(json.dumps({p:{k:v["count"] for k,v in g.items()} for p,g in manifest.items()},indent=2),flush=True)

if __name__=="__main__":
    main()
