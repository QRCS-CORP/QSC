"""QSA-02 profile qualification; independent public fixtures only."""
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[2]
SRC = ROOT / "Source/QSC"
BASE = "8d2ed568276a8009cf4bea8181640ee149c71a46"
BACKENDS = {
    "scalar": (["-march=x86-64","-mno-sha","-mno-avx","-mno-avx2","-mno-avx512f"], []),
    "shani": (["-march=x86-64","-msha","-mssse3","-msse4.1","-mno-avx"], ["sha_ni","ssse3","sse4_1"]),
    "avx2": (["-mavx2","-mbmi2","-mno-sha","-mno-avx512f"], ["avx2","bmi2"]),
    "avx2-shani": (["-mavx2","-mbmi2","-msha","-mno-avx512f"], ["avx2","bmi2","sha_ni","ssse3","sse4_1"]),
    "avx512": (["-mavx2","-mbmi2","-mavx512f","-mavx512bw","-mavx512dq","-mavx512vl","-mno-sha"], ["avx2","bmi2","avx512f","avx512bw","avx512dq","avx512vl"]),
    "arm256": (["-march=armv8-a+crypto"], ["asimd","sha2","aes","pmull"]),
    "arm512": (["-march=armv8.2-a+sha3+crypto"], ["asimd","sha2","sha512","sha3","aes","pmull"]),
    "arm-scalar": (["-march=armv8-a","-DQSC_SYSTEM_ARM_INTRINSICS_DISABLED"], [])
}

def main():
    compiler, backend, profile, dest = sys.argv[1:5]
    out = Path(dest).resolve()
    out.mkdir(parents=True, exist_ok=False)
    flags, required = BACKENDS[backend]
    msvc = compiler == "msvc"
    cc = "cl" if msvc else {"gcc":"gcc-14","clang":"clang-18"}[compiler]
    record = {"schema_version":"1.0","component":"SHA2","campaign":"QSA-02",
              "source_commit":BASE,"assurance_commit":os.getenv("GITHUB_SHA"),
              "workflow_run_id":os.getenv("GITHUB_RUN_ID"),"workflow_run_attempt":os.getenv("GITHUB_RUN_ATTEMPT"),
              "platform":platform.platform(),"architecture":platform.machine(),
              "compiler":compiler,"backend":backend,"profile":profile,
              "status":"incomplete","commands":[],"results":[]}
    def run(args,name,accept=(0,)):
        log=out/(name+".log")
        entry={"argv":args,"log":log.name}
        record["commands"].append(entry)
        print("[START]",name,flush=True)
        with log.open("wb") as f:
            p=subprocess.run(args,cwd=out,stdout=f,stderr=subprocess.STDOUT,timeout=900)
        entry["exit_code"]=p.returncode
        if p.returncode not in accept:
            print(log.read_text(errors="replace")[-12000:],flush=True)
            raise RuntimeError(name+" exit "+str(p.returncode))
        print("[DONE]",name,flush=True)
        return log.read_text(errors="replace")
    try:
        run(["git","-C",str(ROOT),"diff","--exit-code",BASE,"HEAD","--","Source","CMakeLists.txt"],"protected-source-check")
        record["source_sha256"]={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(SRC.glob("*.h"))}
        sources=[SRC/s for s in ("sha2.c","pbmac1.c","intutils.c","memutils.c")]
        record["source_sha256"].update({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sources})
        if not msvc:
            cpu=Path("/proc/cpuinfo").read_text()
            (out/"cpuinfo.log").write_text(cpu)
            feature_sets=[set(x.split()) for x in re.findall(r"^(?:flags|Features)\s*:\s*(.*)$",cpu,re.M)]
            if required and (not feature_sets or any(not set(required)<=s for s in feature_sets)):
                record["status"]="unsupported_runner_cpu"
                raise RuntimeError("Requested CPU features unavailable")
        else:
            run(["systeminfo"],"host-inventory")
        run([cc,"/Bv"] if msvc else [cc,"--version"],"compiler-version", (0,2) if msvc else (0,))
        if profile != "core":
            raise ValueError("Unknown qualification profile")
        guards = {"scalar":["SCALAR"],"shani":["SHANI"],"avx2":["AVX2"],"avx2-shani":["AVX2","SHANI"],"avx512":["AVX512"],"arm256":["ARM256"],"arm512":["ARM256","ARM512"],"arm-scalar":["SCALAR"]}
        defines = ["QSA_EXPECT_" + g for g in guards[backend]]
        files=[str(HERE/"Harness/sha2_qualification.c"),*map(str,sources)]
        if msvc:
            common=[cc,"/nologo","/std:c11","/O2","/DNDEBUG","/D_CRT_SECURE_NO_WARNINGS","/Gy","/Z7","/I"+str(SRC),"/I"+str(out),*["/D"+d for d in defines]]
        else:
            common=[cc,"-std=gnu11","-O2","-g","-DNDEBUG","-ffunction-sections","-fdata-sections","-I"+str(SRC),"-I"+str(out),*flags,*["-D"+d for d in defines]]
            if backend in ("scalar","arm-scalar"):
                common+=["-fno-tree-vectorize"] if compiler=="gcc" else ["-fno-vectorize","-fno-slp-vectorize"]
        run([sys.executable,str(HERE/"References/reference.py"),str(out)],"reference")
        os.environ["ASAN_OPTIONS"]="halt_on_error=1" if msvc else "halt_on_error=1:detect_leaks=1"
        os.environ["UBSAN_OPTIONS"]="halt_on_error=1:print_stacktrace=1"
        if not msvc:
            run([*common,"-dM","-E",str(HERE/"Harness/sha2_qualification.c")],"compiled-macros")
        for mode in ("release","sanitizer"):
            exe=out/(mode+(".exe" if msvc else ""))
            if msvc:
                extra=["/fsanitize=address","/Zi"] if mode=="sanitizer" else []
                args=[*common,*extra,*files,"/Fe:"+str(exe),"/link","/INCREMENTAL:NO","/OPT:REF","/MAP:"+str(out/(mode+".map")),"/DEBUG:FULL","/PDB:"+str(out/(mode+".pdb")),"Bcrypt.lib"]
            else:
                extra=["-fsanitize=address,undefined","-fno-sanitize-recover=all","-fno-omit-frame-pointer","-fno-pie","-no-pie"] if mode=="sanitizer" else []
                args=[*common,*extra,*files,"-Wl,--gc-sections","-pthread","-o",str(exe)]
            run(args,mode+"-build")
            log=run([str(exe)],mode+"-run")
            ids=re.findall(r"^\[(PASS|FAIL)\] (QSA-\S+)",log,re.M)
            expected = {"QSA-SHA2-KAT-001"} | {f"QSA-{family}-FUNC-{bits}" for family in ("SHA2","HMAC","HKDF","PBMAC1") for bits in (256,384,512)}
            if len(ids)!=len(expected) or {i for _,i in ids}!=expected or any(s!="PASS" for s,_ in ids) or "Summary: PASS" not in log:
                raise RuntimeError("Test register mismatch")
            record["results"].append({"mode":mode,"tests":[{"id":i,"status":s.lower()} for s,i in ids],"binary_sha256":hashlib.sha256(exe.read_bytes()).hexdigest()})
            if mode=="release":
                run(["dumpbin","/DISASM",str(exe)] if msvc else ["objdump","-d","-w",str(exe)],"disassembly")
        if compiler=="gcc":
            for name in ("sha2","pbmac1"):
                log=run([*common,"-fanalyzer","-Wall","-Wextra","-c",str(SRC/(name+".c")),"-o",str(out/(name+"-static.o"))],name+"-static-analysis")
                record.setdefault("static_warning_counts",{})[name]=len(re.findall(r"\bwarning:",log))
            exe=out/"coverage"
            run([*common,"--coverage",*files,"-Wl,--gc-sections","-pthread","-o",str(exe)],"coverage-build")
            run([str(exe)],"coverage-run")
            for name in ("sha2","pbmac1"):
                gcno=list(out.glob("*"+name+".gcno"))
                if len(gcno)!=1:
                    raise RuntimeError("Missing "+name+" coverage object")
                run(["gcov-14","-b","-c","-j",str(gcno[0])],name+"-coverage-report")
        record["status"]="executed_review_pending"
    except Exception as e:
        record["error"]=str(e)
        print("[INCOMPLETE]",e,flush=True)
    finally:
        record["artifacts"]={p.relative_to(out).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.rglob("*")) if p.is_file()}
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        (out/"SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out).as_posix()}\n" for p in sorted(out.rglob("*")) if p.is_file()))
        print(json.dumps({k:record[k] for k in ("compiler","backend","profile","status","results","error") if k in record},indent=2),flush=True)
    return 0 if record["status"]=="executed_review_pending" else 1

if __name__=="__main__":
    sys.exit(main())
