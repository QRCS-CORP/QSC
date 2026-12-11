"""QSA-04A profile qualification; original public fixtures only."""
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
TEST = ROOT / "Source/QSCTest"
BASE = "6b9f223b84b0614557d4051892786a0fcdbaa914"
BACKENDS = {
    "scalar": (["-march=x86-64", "-mno-aes", "-mno-avx", "-mno-avx2", "-mno-avx512f"], []),
    "aesni": (["-maes", "-mssse3", "-msse4.1", "-mno-avx"], ["aes","ssse3","sse4_1"]),
    "vaes256": (["-maes","-mssse3","-msse4.1","-mavx2","-mbmi2","-mvaes","-mno-avx512f","-DQSC_RCS_ENABLE_VAES256"], ["aes","ssse3","sse4_1","avx2","bmi2","vaes"]),
    "vaes512": (["-maes","-mssse3","-msse4.1","-mavx2","-mbmi2","-mvaes","-mavx512f","-mavx512bw","-mavx512dq","-mavx512vl"], ["aes","ssse3","sse4_1","avx2","bmi2","vaes","avx512f","avx512bw","avx512dq","avx512vl"]),
    "arm": (["-march=armv8-a+crypto"], ["aes","asimd"]),
    "arm-preconvert": (["-march=armv8-a+crypto","-DQSC_RCS_ARM_PRECONVERT_KEYS"], ["aes","asimd"])
}

def main():
    compiler, backend, profile, dest = sys.argv[1:5]
    out = Path(dest).resolve()
    out.mkdir(parents=True, exist_ok=False)
    flags, required = BACKENDS[backend]
    msvc = compiler == "msvc"
    cc = "cl" if msvc else {"gcc":"gcc-14","clang":"clang-18"}[compiler]
    record = {"schema_version":"1.0","component":"RCS","campaign":"QSA-04A",
              "source_commit":BASE,"assurance_commit":os.getenv("GITHUB_SHA"),
              "workflow_run_id":os.getenv("GITHUB_RUN_ID"),"workflow_run_attempt":os.getenv("GITHUB_RUN_ATTEMPT"),
              "platform":platform.platform(),"architecture":platform.machine(),
              "compiler":compiler,"backend":backend,"round_profile":profile,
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
        sources=[SRC/s for s in ("rcs.c","sha3.c","intutils.c","memutils.c")]
        sources += [TEST/"rcs_test.c"]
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
        defines=["QSC_RCS_EXTENDED_ROUND_COUNTS"] if profile=="extended" else []
        guard={"scalar":"QSA_EXPECT_SCALAR","aesni":"QSA_EXPECT_AESNI","vaes256":"QSA_EXPECT_VAES256","vaes512":"QSA_EXPECT_VAES512","arm":"QSA_EXPECT_ARM","arm-preconvert":"QSA_EXPECT_ARM"}[backend]
        defines.append(guard)
        files=[str(HERE/"Harness/rcs_qualification.c"),*map(str,sources)]
        if msvc:
            files.append(str(SRC/"csp.c"))
            common=[cc,"/nologo","/std:c11","/O2","/DNDEBUG","/D_CRT_SECURE_NO_WARNINGS","/Gy","/I"+str(SRC),"/I"+str(TEST),*["/D"+d for d in defines]]
        else:
            common=[cc,"-std=gnu11","-O2","-g","-DNDEBUG","-ffunction-sections","-fdata-sections","-I"+str(SRC),"-I"+str(TEST),*flags,*["-D"+d for d in defines]]
            if backend=="scalar":
                common+=["-fno-tree-vectorize"] if compiler=="gcc" else ["-fno-vectorize","-fno-slp-vectorize"]
        run([sys.executable,str(HERE/"References/reference.py"),profile],"reference")
        os.environ["ASAN_OPTIONS"]="halt_on_error=1"
        os.environ["UBSAN_OPTIONS"]="halt_on_error=1:print_stacktrace=1"
        for mode in ("release","sanitizer"):
            exe=out/(mode+(".exe" if msvc else ""))
            if msvc:
                extra=["/fsanitize=address","/Zi"] if mode=="sanitizer" else []
                args=[*common,*extra,*files,"/Fe:"+str(exe),"/link","/INCREMENTAL:NO","/OPT:REF","Bcrypt.lib"]
            else:
                extra=["-fsanitize=address,undefined","-fno-sanitize-recover=all","-fno-omit-frame-pointer","-fno-pie","-no-pie"] if mode=="sanitizer" else []
                args=[*common,*extra,*files,"-Wl,--gc-sections","-pthread","-o",str(exe)]
            run(args,mode+"-build")
            log=run([str(exe)],mode+"-run")
            ids=re.findall(r"^\[(PASS|FAIL)\] (QSA-RCS-\S+)",log,re.M)
            if len(ids)!=5 or any(s!="PASS" for s,_ in ids) or "Summary: PASS" not in log:
                raise RuntimeError("Test register mismatch")
            record["results"].append({"mode":mode,"tests":[{"id":i,"status":s.lower()} for s,i in ids],"binary_sha256":hashlib.sha256(exe.read_bytes()).hexdigest()})
            if mode=="release":
                run(["dumpbin","/DISASM",str(exe)] if msvc else ["objdump","-d","-w",str(exe)],"disassembly")
        if compiler=="gcc" and backend=="scalar":
            log=run([*common,"-fanalyzer","-Wall","-c",str(SRC/"rcs.c"),"-o",str(out/"rcs-static.o")],"static-analysis")
            record["static_warning_count"]=len(re.findall(r"\bwarning:",log))
            exe=out/"coverage"
            run([*common,"--coverage",*files,"-Wl,--gc-sections","-pthread","-o",str(exe)],"coverage-build")
            run([str(exe)],"coverage-run")
            gcno=list(out.glob("*rcs.gcno"))
            if len(gcno)!=1:
                raise RuntimeError("Missing RCS coverage object")
            run(["gcov-14","-b","-c",str(gcno[0])],"coverage-report")
        record["status"]="executed_review_pending"
    except Exception as e:
        record["error"]=str(e)
        print("[INCOMPLETE]",e,flush=True)
    finally:
        record["artifacts"]={p.relative_to(out).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.rglob("*")) if p.is_file()}
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        (out/"SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out).as_posix()}\n" for p in sorted(out.rglob("*")) if p.is_file()))
        print(json.dumps({k:record[k] for k in ("compiler","backend","round_profile","status","results","error") if k in record},indent=2),flush=True)
    return 0 if record["status"]=="executed_review_pending" else 1

if __name__=="__main__":
    sys.exit(main())
