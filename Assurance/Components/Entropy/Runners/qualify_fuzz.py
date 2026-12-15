"""Bounded public-fixture CSG, HCG and SecureRandom property fuzzing."""
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE=Path(__file__).resolve().parents[1]
ROOT=HERE.parents[2]
SRC=ROOT/"Source/QSC"
from qualify import BASE, SOURCES

def main():
    mode,profile,dest=sys.argv[1:4]
    assert mode == "fuzz" and profile == "core"
    out=Path(dest).resolve()
    out.mkdir(parents=True,exist_ok=False)
    record={"schema_version":"1.0","component":"QSA-06B","test_id":"QSA-RANDOM-FUZZ-002","scope":"Public bounded, fully allocated generator and cache properties; no external or native entropy inputs","source_commit":BASE,"assurance_commit":os.getenv("GITHUB_SHA"),"workflow_run_id":os.getenv("GITHUB_RUN_ID"),"workflow_run_attempt":os.getenv("GITHUB_RUN_ATTEMPT"),"profile":profile,"mode":mode,"status":"incomplete","commands":[]}
    def run(args,name,timeout=600):
        log=out/(name+".log")
        entry={"argv":args,"log":log.name}
        record["commands"].append(entry)
        start=time.monotonic()
        with log.open("wb") as f:
            p=subprocess.run(args,cwd=out,stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
        entry.update(exit_code=p.returncode,elapsed_seconds=round(time.monotonic()-start,3))
        content=log.read_text(errors="replace")
        print(content[-8000:],flush=True)
        if p.returncode:
            raise RuntimeError(name+" exited "+str(p.returncode))
        return content
    try:
        run(["git","-C",str(ROOT),"diff","--exit-code",BASE,"HEAD","--","Source","CMakeLists.txt","cmake"],"source")
        (out/"cpuinfo.log").write_text(Path("/proc/cpuinfo").read_text())
        cc="clang-18"
        run([cc,"--version"],"compiler")
        flags=["-std=gnu11","-O1","-g","-DNDEBUG","-march=x86-64","-mno-aes","-mno-avx","-I"+str(SRC),"-fno-omit-frame-pointer","-ffunction-sections","-fdata-sections","-fno-pie","-no-pie"]
        exe=out/mode
        sources=[str(SRC/(name+".c")) for name in SOURCES]
        harness=HERE/"Harness/randomness_fuzz.c"
        record["source_sha256"]={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in [*sorted(SRC.glob("*.h")),*map(Path,sources),harness]}
        sanitizer=["-fsanitize=fuzzer,address,undefined","-fno-sanitize-recover=all"]
        run([cc,*flags,*sanitizer,str(harness),*sources,"-pthread","-lm","-ldl","-Wl,--gc-sections","-o",str(exe)],"build")
        corpus=out/"corpus"
        corpus.mkdir()
        for i,n in enumerate((4,5,6,31,64,65,127,128,129,152,160,256)):
            (corpus/str(i)).write_bytes(bytes((j+i)&255 for j in range(n)))
        os.environ["ASAN_OPTIONS"]="halt_on_error=1:detect_leaks=1"
        os.environ["UBSAN_OPTIONS"]="halt_on_error=1:print_stacktrace=1"
        log=run([str(exe),str(corpus),"-seed=20261211","-runs=50000","-max_len=256","-timeout=10","-max_total_time=300"],"fuzz",360)
        m=re.search(r"Done (\d+) runs in (\d+) second",log)
        if not m or int(m[1])<50000 or re.search(r"ERROR:|runtime error:",log):
            raise RuntimeError("Incomplete fuzz screen")
        record["metrics"]={"executions":int(m[1]),"reported_duration_seconds":int(m[2]),"minimum_accepted_executions":50000}
        record["status"]="executed_review_pending"
    except Exception as e:
        record["error"]=str(e)
        print("[INCOMPLETE]",e,flush=True)
    finally:
        record["artifacts"]={p.relative_to(out).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.rglob("*")) if p.is_file()}
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        (out/"SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out).as_posix()}\n" for p in sorted(out.rglob("*")) if p.is_file()))
        print(json.dumps({k:record[k] for k in ("status","test_id","metrics","error") if k in record},indent=2),flush=True)
    return 0 if record["status"]=="executed_review_pending" else 1

if __name__=="__main__":
    sys.exit(main())
