"""Selected scalar timing screening with retained controls and raw traces."""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parents[1]
ROOT=HERE.parents[2]
SRC=ROOT/"Source/QSC"
BASE="023889ab3573c1be6fb4bb340aa5bbe59f4fa407"

def main():
    compiler,profile,dudect,dest=sys.argv[1:5]
    out=Path(dest).resolve()
    out.mkdir(parents=True,exist_ok=False)
    record={"schema_version":"1.0","source_commit":BASE,"assurance_commit":os.getenv("GITHUB_SHA"),"compiler":compiler,"round_profile":profile,"backend":"scalar","status":"incomplete","commands":[],"tests":[]}
    def run(args,name):
        log=out/(name+".log")
        record["commands"].append({"argv":args,"log":log.name})
        with log.open("wb") as f:
            p=subprocess.run(args,cwd=out,stdout=f,stderr=subprocess.STDOUT,timeout=900)
        record["commands"][-1]["exit_code"]=p.returncode
        if p.returncode:
            print(log.read_text(errors="replace")[-6000:],flush=True)
            raise RuntimeError(name+" failed")
        return log.read_text(errors="replace")
    try:
        run(["git","-C",str(ROOT),"diff","--exit-code",BASE,"HEAD","--","Source","CMakeLists.txt"],"protected-source-check")
        (out/"cpuinfo.log").write_text(Path("/proc/cpuinfo").read_text())
        cc={"gcc":"gcc-14","clang":"clang-18"}[compiler]
        run([cc,"--version"],"compiler")
        exe=out/"timing"
        flags=["-std=gnu11","-O2","-DNDEBUG","-march=x86-64","-mno-aes","-mno-avx","-mno-avx2","-mno-avx512f","-I"+str(SRC),"-I"+str(Path(dudect).resolve()/"src")]
        flags+=["-fno-tree-vectorize"] if compiler=="gcc" else ["-fno-vectorize","-fno-slp-vectorize"]
        if profile=="extended":
            flags.append("-DQSC_CSX_EXTENDED_ROUND_COUNTS")
        run([cc,*flags,str(HERE/"Harness/csx_timing.c"),*[str(SRC/s) for s in ("csx.c","sha3.c","memutils.c","intutils.c")],"-lm","-pthread","-o",str(exe)],"build")
        for target,name in ((0,"positive-control"),(1,"negative-control"),(2,"authenticated-encryption"),(3,"key-expansion-disposal")):
            trace=out/(name+".bin")
            log=run([str(exe),str(target),str(trace)],name)
            m=re.search(r"^QSA_RESULT (\d+) (\d+) (\d+) (\d+) (\d+) (\d+) (\S+) (\d+)$",log,re.M)
            if not m or int(m[1])!=target:
                raise RuntimeError("Missing measurement result")
            t=float(m[7])
            detected=int(m[8])==1
            samples=int(m[3])+int(m[4])
            good=(detected and t>=10) if target==0 else (not detected and t<10 and samples>=900000)
            result={"id":"QSA-CSX-CT-"+str(target),"name":name,"samples":samples,"max_abs_t":t,"detected":detected,"status":"control_qualified" if target<2 and good else "no_timing_difference_detected" if good else "review_required","trace":trace.name}
            record["tests"].append(result)
            print(json.dumps(result),flush=True)
        record["status"]="screening_completed" if all(t["status"]!="review_required" for t in record["tests"]) else "review_required"
    except Exception as e:
        record["error"]=str(e)
        print("[INCOMPLETE]",e,flush=True)
    finally:
        record["artifacts"]={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.iterdir()) if p.is_file()}
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        (out/"SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(out.iterdir()) if p.is_file()))
    return 0 if record["status"]=="screening_completed" else 1

if __name__=="__main__":
    sys.exit(main())
