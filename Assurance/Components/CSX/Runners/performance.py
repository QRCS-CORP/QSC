"""CSX performance evidence; no speed threshold is a security acceptance criterion."""
import hashlib
import json
import os
import platform
import re
import statistics
import subprocess
import sys
from pathlib import Path
from qualify import BACKENDS, BASE, HERE, ROOT, SRC

def main():
    backend,dest=sys.argv[1:3]
    out=Path(dest).resolve()
    out.mkdir(parents=True,exist_ok=False)
    record={"schema_version":"1.0","component":"CSX","source_commit":BASE,"assurance_commit":os.getenv("GITHUB_SHA"),"workflow_run_id":os.getenv("GITHUB_RUN_ID"),"workflow_run_attempt":os.getenv("GITHUB_RUN_ATTEMPT"),"platform":platform.platform(),"compiler":"gcc-14","backend":backend,"status":"incomplete","commands":[],"results":[]}
    def run(args,name):
        log=out/(name+".log")
        entry={"argv":args,"log":log.name}
        record["commands"].append(entry)
        with log.open("wb") as f:
            p=subprocess.run(args,cwd=out,stdout=f,stderr=subprocess.STDOUT,timeout=300)
        entry["exit_code"]=p.returncode
        s=log.read_text(errors="replace")
        print(s[-8000:],flush=True)
        if p.returncode:
            raise RuntimeError(name+" failed")
        return s
    try:
        run(["git","-C",str(ROOT),"diff","--exit-code",BASE,"HEAD","--","Source","CMakeLists.txt"],"source-check")
        cpu=Path("/proc/cpuinfo").read_text()
        (out/"cpuinfo.log").write_text(cpu)
        flags,required=BACKENDS[backend]
        features=[set(x.split()) for x in re.findall(r"^(?:flags|Features)\s*:\s*(.*)$",cpu,re.M)]
        if required and (not features or any(not set(required)<=s for s in features)):
            record["status"]="unsupported_runner_cpu"
            raise RuntimeError("Requested CPU features unavailable")
        run(["gcc-14","--version"],"compiler-version")
        affinity=sorted(os.sched_getaffinity(0))
        os.sched_setaffinity(0,{affinity[0]})
        record["cpu_affinity"]=affinity[0]
        source=[str(SRC/s) for s in ("csx.c","sha3.c","memutils.c","intutils.c")]
        for profile in ("default","extended"):
            exe=out/("benchmark-"+profile)
            options=["-std=gnu11","-O2","-DNDEBUG","-I"+str(SRC),*flags]
            if backend in ("scalar","arm-scalar"):
                options.append("-fno-tree-vectorize")
            if profile=="extended":
                options.append("-DQSC_CSX_EXTENDED_ROUND_COUNTS")
            run(["gcc-14",*options,str(HERE/"Harness/csx_performance.c"),*source,"-pthread","-o",str(exe)],profile+"-build")
            log=run([str(exe)],profile+"-measurements")
            rows=re.findall(r"^QSA_PERF (\d+) (initialize|encrypt) (\d+) (\d+) (\d+\.\d+)$",log,re.M)
            if len(rows)!=10 or len(re.findall(r"^\[PASS\] QSA-CSX-PERF-",log,re.M))!=1:
                raise RuntimeError("Incomplete measurement set")
            for k in ("64",):
                for mode in ("initialize","encrypt"):
                    data=[(int(i),int(n),float(s)) for key,m,i,n,s in rows if key==k and m==mode]
                    if sorted(x[0] for x in data)!=list(range(5)) or any(n<=0 or s<=0 for _,n,s in data):
                        raise RuntimeError("Invalid measurement set")
                    rates=[(s*1e6/n if mode=="initialize" else n/s/2**20) for _,n,s in data]
                    record["results"].append({"round_profile":profile,"key_bits":int(k)*8,"operation":mode,"samples":[{"index":i,"work":n,"seconds":s,"value":v} for (i,n,s),v in zip(data,rates)],"unit":"microseconds_per_initialize_and_dispose" if mode=="initialize" else "MiB_per_second","median":statistics.median(rates),"minimum":min(rates),"maximum":max(rates),"binary_sha256":hashlib.sha256(exe.read_bytes()).hexdigest()})
        record["status"]="measured"
    except Exception as exc:
        record["error"]=str(exc)
        print("[INCOMPLETE]",exc,flush=True)
    finally:
        record["artifacts"]={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.iterdir()) if p.is_file()}
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        (out/"SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(out.iterdir()) if p.is_file()))
    return 0 if record["status"]=="measured" else 1

if __name__=="__main__":
    sys.exit(main())
