"""Native QSA-08B execution and provenance capture."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

HERE=Path(__file__).resolve().parents[1]
ROOT=HERE.parents[2]
SRC=ROOT/"Source/QSC"
BASE="0b0971465700d73aa1bc27854e97826b07871cbf"
SETS={"128f":(16,17088),"192f":(24,35664),"256f":(32,49856),"128s":(16,7856),"192s":(24,16224),"256s":(32,29792),"512s":(64,113344)}
LEGACY={"128s":"QSC_SPHINCSPLUS_S1S128SHAKERS","192s":"QSC_SPHINCSPLUS_S3S192SHAKERS","256s":"QSC_SPHINCSPLUS_S5S256SHAKERS","512s":"QSC_SPHINCSPLUS_S6S512SHAKERS"}
FLAGS={"scalar":(["-march=x86-64","-mno-avx"],[]),"avx2":(["-mavx2","-mbmi2"],["avx2","bmi2"]),"avx512":(["-mavx2","-mbmi2","-mavx512f","-mavx512bw","-mavx512dq","-mavx512vl"],["avx2","bmi2","avx512f","avx512bw","avx512dq","avx512vl"]),"arm":([],[])}

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def main():
    compiler,backend,profile,dest,fixturedir=sys.argv[1:6]
    out=Path(dest).resolve();out.mkdir(parents=True,exist_ok=False)
    fixtures=Path(fixturedir).resolve()
    provenance=json.loads((fixtures/"fixture-provenance.json").read_text())
    shutil.copyfile(fixtures/"fixture-provenance.json",out/"fixture-provenance.json")
    cc={"gcc":"gcc-14","clang":"clang-18","apple-clang":"clang","msvc":"cl"}[compiler]
    win=compiler=="msvc";linux=platform.system()=="Linux"
    flags,features=FLAGS[backend]
    harness=HERE/"Harness/slhdsa_vectors.c"
    common_sources=[SRC/f"{n}.c" for n in ("sha3","sha2","memutils","intutils")]
    record=dict(schema_version="1.0",campaign="QSA-08B",source_commit=BASE,assurance_commit=os.getenv("GITHUB_SHA"),workflow_run_id=os.getenv("GITHUB_RUN_ID"),workflow_run_attempt=os.getenv("GITHUB_RUN_ATTEMPT"),compiler=compiler,backend=backend,profile=profile,platform=platform.platform(),architecture=platform.machine(),status="incomplete",commands=[],results=[])
    errors=[]
    def run(args,name,cwd=out,accepted=(0,),timeout=2400):
        log=out/(name+".log")
        argv=list(map(str,args))
        step=dict(argv=argv,cwd=str(cwd),log=log.name);record["commands"].append(step)
        with log.open("wb") as stream:
            p=subprocess.run(argv,cwd=cwd,stdout=stream,stderr=subprocess.STDOUT,timeout=timeout)
        step["exit_code"]=p.returncode
        data=log.read_text(errors="replace")
        if p.returncode not in accepted:
            print(data[-10000:],flush=True)
            raise RuntimeError(f"{name}: exit {p.returncode}")
        return data
    try:
        run(["git","-C",ROOT,"diff","--exit-code",BASE,"HEAD","--","Source","CMakeLists.txt","cmake"],"source-check")
        record["source_sha256"]={str(p.relative_to(ROOT)):sha(p) for p in [*sorted(SRC.glob("sphincsplus*")),*common_sources,harness,Path(__file__),HERE/"References/prepare_vectors.py"] if p.is_file()}
        if linux:
            cpu=Path("/proc/cpuinfo").read_text()
            (out/"cpuinfo.log").write_text(cpu)
            cores=[set(x.split()) for x in re.findall(r"^(?:flags|Features)\s*:\s*(.*)$",cpu,re.M)]
            if features and (not cores or any(not set(features)<=c for c in cores)):
                raise RuntimeError("Requested CPU features unavailable")
        elif win:run(["systeminfo"],"host-inventory")
        else:run(["sysctl","-a"],"host-inventory")
        run([cc,"/Bv"] if win else [cc,"--version"],"compiler-version",accepted=(0,2) if win else (0,))
        os.environ["ASAN_OPTIONS"]="halt_on_error=1:detect_leaks=1" if linux else "halt_on_error=1"
        os.environ["UBSAN_OPTIONS"]="halt_on_error=1:print_stacktrace=1"
        if win:
            common=[cc,"/nologo","/std:c11","/O2","/DNDEBUG","/D_CRT_SECURE_NO_WARNINGS","/Gy","/I"+str(SRC)]
            if backend=="avx2":common+=["/arch:AVX2"]
            if profile=="sanitizer":common+=["/fsanitize=address","/Zi"]
            linker=["/link","/INCREMENTAL:NO","/OPT:REF","/DEBUG:FULL","Bcrypt.lib","Advapi32.lib"]
        else:
            common=[cc,"-std=gnu11","-O2","-g","-DNDEBUG","-ffunction-sections","-fdata-sections","-I"+str(SRC),*flags]
            linker=["-pthread","-lm","-Wl,--gc-sections","-ldl"] if linux else ["-pthread","-lm","-Wl,-dead_strip"]
            if profile=="sanitizer":
                common+=["-fsanitize=address,undefined","-fno-sanitize-recover=all","-fno-omit-frame-pointer"]
                if linux:common+=["-fno-pie","-no-pie"]
            if profile=="coverage":common+=["--coverage","-O0"]
            if profile=="static":common+=["-fanalyzer","-Wall","-Wextra"]
        def qualify(p,selected=False):
            n,sig=SETS[p];name=("selected-" if selected else "qualified-")+p
            work=out/name;work.mkdir()
            prefix="qsc_sphincsplus" if selected else f"qsc_sphincsplus_shake{p}"
            label=("SELECTED-" if selected else "")+p.upper()
            defs=[f"QSA_PREFIX={prefix}",f"QSA_N={n}U",f"QSA_SIG={sig}U",f'QSA_LABEL="{label}"',f"QSA_PREHASH={int(p!='512s' and not selected)}"]
            if selected:defs+=["QSA_SELECTED=1",LEGACY[p]]
            # The qualified extension includes the historic backend itself; never link a duplicate.
            src=[SRC/"sphincsplus.c",SRC/"sphincsplusbase.c"] if selected else [SRC/f"sphincsplus_shake{p}.c"]
            if not selected and p!="512s":
                for name2,info in provenance["fixtures"][p].items():
                    fp=fixtures/p/(name2+".bin")
                    if sha(fp)!=info["sha256"]:raise RuntimeError("Fixture hash mismatch")
                    shutil.copyfile(fp,work/fp.name)
            exe=work/("qualify.exe" if win else "qualify")
            defines=[("/D" if win else "-D")+d for d in defs]
            if win:
                # MSVC process arguments preserve quoted macro values when passed as an argv list.
                args=[*common,*defines,harness,*src,*common_sources,"/Fe:"+str(exe),*linker,"/MAP:"+str(work/"qualify.map")]
            else:
                args=[*common,*defines,harness,*src,*common_sources,*linker,"-o",exe]
                macros=run([*common,*defines,"-dM","-E",harness],name+"-macros",cwd=work)
                if (backend=="avx2" or backend=="avx512") and "QSC_SYSTEM_HAS_AVX2" not in macros:raise RuntimeError("AVX2 path not enabled")
                if backend=="arm" and "QSC_SYSTEM_ARM_INTRINSICS" not in macros:raise RuntimeError("ARM path not enabled")
            run(args,name+"-build",cwd=work)
            if profile=="release" and not win:
                tool="objdump" if linux else "otool"
                run([tool,"-d" if linux else "-tvV",exe],name+"-disassembly",cwd=work)
            log=run([exe],name+"-run",cwd=work)
            print(log,flush=True)
            tests=[dict(id=x,status="pass",cases=int(k)) for x,k in re.findall(r"^PASS (QSA-SLHDSA-[A-Z0-9-]+) (\d+)$",log,re.M)]
            expected={f"QSA-SLHDSA-{label}-LIFECYCLE-001":1,f"QSA-SLHDSA-{label}-ATTACHED-001":1}
            if not selected and p!="512s":
                for k,suffix in (("keygen","KEYGEN"),("sign","SIGN"),("verify","VERIFY")):
                    expected[f"QSA-SLHDSA-{label}-"+("ACVP-KEYGEN" if suffix=="KEYGEN" else suffix+"-FIXTURES")+"-001"]=provenance["fixtures"][p][k]["count"]
            if {t["id"]:t["cases"] for t in tests}!=expected or "SUMMARY 0 failed" not in log:raise RuntimeError("Named test count mismatch")
            policy_lines=re.findall(r"^PREHASH-POLICY PASS (.*)$",log,re.M)
            if not selected and p!="512s":
                expected_policy=sum(c["expected_qsc_outcome"]=="policy_rejection" for k in ("sign","verify") for c in provenance["fixtures"][p][k]["cases"])
                if len(policy_lines)!=expected_policy:
                    raise RuntimeError("Prehash policy case count mismatch")
            record["results"].append(dict(policy_rejections=policy_lines,interface=name,binary=str(exe.relative_to(out)),binary_sha256=sha(exe),log=name+"-run.log",tests=tests,performance=re.findall(r"^PERF (.*)$",log,re.M)))
            if profile=="coverage":
                gcov_dir=work/"coverage";gcov_dir.mkdir()
                for gcno in sorted(work.glob("*.gcno")):
                    run(["gcov-14","-b","-c","-p",gcno],name+"-coverage-"+gcno.stem,cwd=gcov_dir)
        # Isolate expensive extension and selected API evidence to representative native configurations.
        for p in SETS:
            if p=="512s" and not (profile=="release" or (profile=="sanitizer" and backend in ("scalar","arm"))):continue
            try:qualify(p)
            except Exception as e:
                errors.append({"parameter":p,"error":str(e)})
        if profile=="release" and backend in ("scalar","avx2","arm"):
            for p in LEGACY:
                try:qualify(p,True)
                except Exception as e:errors.append({"parameter":"selected-"+p,"error":str(e)})
        if errors:raise RuntimeError(json.dumps(errors))
        record["status"]="executed_review_pending"
    except Exception as e:
        record["error"]=str(e);record["errors"]=errors
        raise
    finally:
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        (out/"SHA256SUMS").write_text("".join(f"{sha(p)}  {p.relative_to(out).as_posix()}\n" for p in sorted(out.rglob("*")) if p.is_file() and p.name!="SHA256SUMS"))

if __name__=="__main__":main()
