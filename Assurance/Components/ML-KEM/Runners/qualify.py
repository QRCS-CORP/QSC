"""Execute isolated QSA-07A public-fixture qualification on native CI hosts."""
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
BASE = "d1d0ae13568e8afe80981ce0dad483c2fd0cad7f"
SETS = (512, 768, 1024, 1280)
FLAGS = {
    "scalar": (["-march=x86-64", "-mno-avx"], []),
    "avx2": (["-mavx2", "-mbmi2"], ["avx2", "bmi2"]),
    "avx512": (["-mavx2", "-mbmi2", "-mavx512f", "-mavx512bw", "-mavx512dq", "-mavx512vl"],
               ["avx2", "bmi2", "avx512f", "avx512bw", "avx512dq", "avx512vl"]),
    "arm": ([], []),
}

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def expected(sets, performance=False):
    result = {}
    for p in sets:
        if p != 1280:
            for i, n in enumerate((25, 25, 10, 10, 10), 1):
                result[f"QSA-MLKEM-{p}-ACVP-{i:03}"] = n
        result[f"QSA-MLKEM-{p}-FUNC-001"] = 64
        if performance:
            result[f"QSA-MLKEM-{p}-PERF-001"] = 768
    return result

def main():
    compiler, backend, profile, destination = sys.argv[1:5]
    out = Path(destination).resolve()
    out.mkdir(parents=True, exist_ok=False)
    cc = {"gcc":"gcc-14", "clang":"clang-18", "msvc":"cl", "apple-clang":"clang"}[compiler]
    win = compiler == "msvc"
    linux = platform.system() == "Linux"
    flags, features = FLAGS[backend]
    harness = HERE / "Harness/mlkem_vectors.c"
    common_sources = [SRC / f"{name}.c" for name in ("sha3", "memutils", "intutils")]
    record = dict(schema_version="1.0", campaign="QSA-07A", source_commit=BASE,
                  assurance_commit=os.getenv("GITHUB_SHA"), workflow_run_id=os.getenv("GITHUB_RUN_ID"),
                  workflow_run_attempt=os.getenv("GITHUB_RUN_ATTEMPT"), compiler=compiler,
                  backend=backend, profile=profile, platform=platform.platform(),
                  architecture=platform.machine(), status="incomplete", commands=[], results=[])
    def run(args, name, accepted=(0,), timeout=1200, cwd=out):
        log = out / (name + ".log")
        item = dict(argv=list(map(str,args)), cwd=str(cwd), log=log.name)
        record["commands"].append(item)
        with log.open("wb") as stream:
            p = subprocess.run(item["argv"], cwd=cwd, stdout=stream, stderr=subprocess.STDOUT, timeout=timeout)
        item["exit_code"] = p.returncode
        result = log.read_text(errors="replace")
        if p.returncode not in accepted:
            print(result[-12000:], flush=True)
            raise RuntimeError(f"{name}: exit {p.returncode}")
        return result

    try:
        run(["git","-C",ROOT,"diff","--exit-code",BASE,"HEAD","--","Source","CMakeLists.txt","cmake"],"source-check")
        inputs = [*sorted(SRC.glob("*.h")), *sorted(SRC.glob("kyber*.c")), *common_sources, harness,
                  HERE / "References/prepare_vectors.py", Path(__file__)]
        record["source_sha256"] = {str(p.relative_to(ROOT)):sha(p) for p in inputs}
        if linux:
            cpu = Path("/proc/cpuinfo").read_text()
            (out / "cpuinfo.log").write_text(cpu)
            cores = [set(x.split()) for x in re.findall(r"^(?:flags|Features)\s*:\s*(.*)$",cpu,re.M)]
            if features and (not cores or any(not set(features) <= core for core in cores)):
                record["status"] = "unsupported_runner_cpu"
                raise RuntimeError("Requested CPU capabilities unavailable")
        elif win:
            run(["systeminfo"],"host-inventory")
        else:
            run(["sysctl","-a"],"host-inventory")
        run([cc,"/Bv"] if win else [cc,"--version"],"compiler-version",(0,2) if win else (0,))
        run([sys.executable, HERE/"References/prepare_vectors.py",out],"vector-preparation")
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1:detect_leaks=1" if linux else "halt_on_error=1"
        os.environ["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        if win:
            common = [cc,"/nologo","/std:c11","/O2","/DNDEBUG","/D_CRT_SECURE_NO_WARNINGS","/Gy","/I"+str(SRC)]
            if backend == "avx2":
                common += ["/arch:AVX2"]
            if profile == "sanitizer":
                common += ["/fsanitize=address","/Zi"]
            linker = ["/link","/INCREMENTAL:NO","/OPT:REF","/DEBUG:FULL","Bcrypt.lib","Advapi32.lib"]
        else:
            common = [cc,"-std=gnu11","-O2","-g","-DNDEBUG","-ffunction-sections","-fdata-sections","-I"+str(SRC),*flags]
            linker = ["-pthread","-lm","-Wl,--gc-sections","-ldl"] if linux else ["-pthread","-lm","-Wl,-dead_strip"]
            if profile == "sanitizer":
                common += ["-fsanitize=address,undefined","-fno-sanitize-recover=all","-fno-omit-frame-pointer"]
                if linux:
                    common += ["-fno-pie","-no-pie"]
            if profile == "coverage":
                common += ["--coverage","-O0"]
            if profile == "static":
                common += ["-fanalyzer","-Wall","-Wextra"]
        if profile == "release":
            common += ["/DQSA_PERFORMANCE" if win else "-DQSA_PERFORMANCE"]
        def build(name, sets, sources, defines):
            exe = out / (name + (".exe" if win else ""))
            if win:
                args = [*common,*["/D"+d for d in defines],harness,*sources,*common_sources,
                        "/Fe:"+str(exe),*linker,"/MAP:"+str(exe.with_suffix(".map")),
                        "/PDB:"+str(exe.with_suffix(".pdb"))]
            else:
                args = [*common,*["-D"+d for d in defines],harness,*sources,*common_sources,*linker,"-o",exe]
                macros = run([*common,*["-D"+d for d in defines],"-dM","-E",harness],name+"-macros")
                record.setdefault("compiled_backends",{})[name] = "avx2" if re.search(r"^#define QSC_SYSTEM_HAS_AVX2\b",macros,re.M) else "reference"
            run(args,name+"-build")
            log = run([exe],name+"-run",(0,1))
            print(log,flush=True)
            rows = re.findall(r"^(PASS|FAIL) (QSA-MLKEM-[A-Z0-9-]+) (\d+)$",log,re.M)
            want = expected(sets, profile == "release")
            if len(rows) != len(want) or {i:int(n) for _,i,n in rows} != want:
                raise RuntimeError("Incomplete or unexpected test register: "+name)
            record["results"].append(dict(interface=name, binary=exe.name, binary_sha256=sha(exe),
                                          log=name+"-run.log", performance=[dict(parameter=int(p),operation=o,operations=int(n),mean_microseconds=float(v),method="C clock() aggregate; platform-dependent clock semantics") for p,o,n,v in re.findall(r"^PERF (\d+) (\w+) (\d+) ([0-9.]+)$",log,re.M)], tests=[dict(id=i,status=s.lower(),cases=int(n) if s=="PASS" else None,expected_cases=int(n)) for s,i,n in rows]))
            if profile == "release":
                if win:
                    run(["dumpbin","/DISASM",exe],name+"-disassembly")
                else:
                    run(["objdump" if linux else "otool","-d" if linux else "-tvV",exe],name+"-disassembly")
            if profile == "coverage":
                notes = sorted(out.glob(name+"-*.gcno"))
                if not notes:
                    raise RuntimeError("Missing coverage instrumentation")
                coverage_dir = out / (name+"-coverage")
                coverage_dir.mkdir()
                for n in notes:
                    run(["gcov-14","-b","-c","-l","-p",n],"coverage-"+n.stem,cwd=coverage_dir)
        build("qualified", SETS, [SRC / f"kyber{p}.c" for p in SETS], [])
        for p, level in ((512,1),(768,3),(1024,5)):
            build(f"selected-{p}",(p,),[SRC/"kyber.c",SRC/"kyberbase.c",SRC/"kyberbase_avx2.c"],
                  [f"QSC_TLS_SECURITY_CLASS_{level}","QSA_SELECTED_ONLY",f"QSA_SELECTED_{p}"])
        if any(t["status"]!="pass" for g in record["results"] for t in g["tests"]):
            raise RuntimeError("One or more named vector groups failed")
        record["status"]="executed_review_pending"
    except Exception as exc:
        record["error"]=str(exc)
        print("[INCOMPLETE]",exc,flush=True)
    finally:
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        (out/"SHA256SUMS").write_text("".join(f"{sha(p)}  {p.relative_to(out).as_posix()}\n" for p in sorted(out.rglob("*")) if p.is_file() and p.name!="SHA256SUMS"))
    return 0 if record["status"]=="executed_review_pending" else 1

if __name__=="__main__":
    sys.exit(main())
