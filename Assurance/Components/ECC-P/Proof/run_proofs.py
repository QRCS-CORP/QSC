"""Proof-only ECC assurance: bounded CBMC and whole-call binary relational attempts.
Reports only proof dispositions; no concrete counterexamples, input traces or
instruction-level diagnostic data are retained or published.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
SRC = ROOT / "Source/QSC"
HERE = Path(__file__).resolve().parent
BASE = "edaab8bed402a08d1c2716492545553abf59afb0"
CORE = ("ecdhp256","ecdhp384","ecdhp521","ecdsap256","ecdsap384","ecdsap521","ed25519","ed448","eddh25519","eddh448","eddsa25519","eddsa448")
COMMON = ("aes","sha2","sha3","intutils","memutils","csp","transpose","donna128","async","cpuidex","sysutils","stringutils","consoleutils")
PORTABLE = ("QSC_ECDH_P256_PORTABLE","QSC_ECDHP384_FORCE_PORTABLE","QSC_ECDHP521_FORCE_PORTABLE","QSC_ECDSAP256_FORCE_PORTABLE=1","QSC_ECDSAP384_FORCE_PORTABLE","QSC_ECDSAP521_FORCE_PORTABLE","QSC_EDDH448_FORCE_PORTABLE","QSC_ED448_FORCE_PORTABLE")
ACCELERATED = ("QSC_ECDSAP256_USE_INTRINSICS=1","QSC_ECDSAP256_ENABLE_BMI2=1","QSC_ECDSAP256_USE_SIMD=1","QSC_ECDSAP256_ENABLE_AVX2=1")

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def run(command, directory, timeout):
    # Retain only aggregate dispositions from the analyzers.
    try:
        r=subprocess.run([str(a) for a in command],cwd=directory,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
        return r.returncode,r.stdout.decode(errors="replace"),False
    except subprocess.TimeoutExpired as e:
        return None,(e.stdout or b"").decode(errors="replace"),True

def capture(command,directory,timeout,log_path):
    code,log,expired=run(command,directory,timeout)
    log_path.write_text(log)
    return code,expired

def result_entry(target,code,log,expired,kind):
    # Strict proof gate: a complete successful solver status, no missing models or unsupported operations.
    incomplete = bool(re.search(r"(?i)(unwinding assertion.*fail|unresolved|no body for|missing function body|unsupported (instruction|operation)|unexplored paths.*[1-9]|incomplete exploration|solver.*unknown|maximum depth reached|exploration cut|execution aborted)",log))
    nonvacuous_cbmc = bool(re.search(r"(?i)0 of [1-9][0-9]* failed",log))
    nonvacuous_binary = bool(re.search(r"(?i)[1-9][0-9]* visited paths",log)) and bool(re.search(r"(?i)[1-9][0-9]* / [1-9][0-9]* (memory access|control flow) checks pass",log))
    if expired:
        status="resource_limit"
    elif kind=="cbmc" and code==0 and "VERIFICATION SUCCESSFUL" in log and nonvacuous_cbmc and not incomplete:
        status="bounded_proof_completed"
    elif kind=="binsec" and code==0 and re.search(r"Program status is\s*:\s*secure\b",log,re.I) and nonvacuous_binary and not incomplete:
        status="bounded_binary_proof_completed"
    elif "VERIFICATION FAILED" in log or re.search(r"Program status is\s*:\s*insecure\b",log,re.I):
        status="review_required_not_proved"
    else:
        status="not_proved_or_tool_incomplete"
    return dict(**target,disposition=status,exit_code=code,timeout=expired,analyzer_output_sha256=hashlib.sha256(log.encode()).hexdigest())

def extract_function(path,name):
    text=path.read_text()
    match=re.search(r"(?m)^void "+re.escape(name)+r"\([^\n]*\)\s*\{",text)
    if not match:
        raise RuntimeError("Control function not found")
    i=match.end()
    level=1
    while level:
        if text[i]=="{": level+=1
        if text[i]=="}": level-=1
        i+=1
    return text[match.start():i]

def controls(out,seconds):
    results=[]
    for curve,n,file,func,lo,hi,mask,value in [
        ("25519",32,"ed25519.c","qsc_sc25519_clamp",7,31,192,64),
        ("448",56,"ed448.c","qsc_sc448_clamp",3,55,128,128)]:
        source=SRC/file
        function=extract_function(source,func)
        # Exact implementation of the named helper plus an independent CBMC contract.
        c=out/("control-"+curve+".c")
        c.write_text((HERE/"cbmc_ecc.c").read_text().split("#include",1)[0]+"#include <stdint.h>\n#include <stddef.h>\n#define QSC_ASSERT(x) ((void)0)\n"+function+f"""
int main(void)
{{
    uint8_t scalar[{n}U];
    uint8_t before[{n}U];
    size_t i;
    __CPROVER_havoc_object(scalar);
    for (i = 0U; i < {n}U; ++i) {{ before[i] = scalar[i]; }}
    {func}(scalar);
    __CPROVER_assert((scalar[0U] & {lo}U) == 0U, "low bits");
    __CPROVER_assert((scalar[{hi}U] & {mask}U) == {value}U, "high bits");
    for (i = 1U; i < {hi}U; ++i) {{ __CPROVER_assert(scalar[i] == before[i], "preserved bytes"); }}
    return 0;
}}
""")
        cmd=["cbmc",c,"--unwind","64","--unwinding-assertions","--bounds-check","--pointer-check","--signed-overflow-check","--undefined-shift-check","--div-by-zero-check"]
        code,log,expired=run(cmd,out,seconds)
        target=dict(test_id="QSA-"+curve+"-CBMC-CONTROL-001",entry=func,source_sha256=digest(source),function_sha256=hashlib.sha256(function.encode()).hexdigest(),command=[str(x) for x in cmd])
        results.append(result_entry(target,code,log,expired,"cbmc"))
    return results

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=("cbmc","binsec","controls"))
    parser.add_argument("backend",choices=("native","portable","accelerated"))
    parser.add_argument("destination",type=Path)
    parser.add_argument("--group",choices=("p256","p384","p521","25519","448","all"),default="all")
    parser.add_argument("--seconds",type=int,default=90)
    parser.add_argument("--local-preflight",action="store_true",help="Record tool availability only; never claim proof.")
    args=parser.parse_args()
    out=args.destination.resolve()
    out.mkdir(parents=True,exist_ok=False)
    record=dict(source_commit=BASE,runner_commit=os.getenv("GITHUB_SHA"),mode=args.mode,backend=args.backend,group=args.group,seconds_per_target=args.seconds,status="incomplete",results=[],scope="exact source and fixed public lengths; no unbounded or unfettered production proof")
    try:
        tool="cbmc" if args.mode in ("cbmc","controls") else "binsec"
        if not shutil.which(tool):
            record["status"]="tool_unavailable"
            print("TOOL_UNAVAILABLE",tool,flush=True)
            raise SystemExit(2)
        if args.local_preflight:
            record["status"]="tool_present_preflight_only"
            raise SystemExit(0)
        code,expired=capture(["git","-C",ROOT,"diff","--exit-code",BASE,"HEAD","--","Source","CMakeLists.txt","cmake"],out,30,out/"protected-source.log")
        if expired or code!=0:
            raise RuntimeError("Pinned source identity check failed")
        version_cmd=[tool,"--version"] if tool=="cbmc" else [tool,"-version"]
        _,_=capture(version_cmd,out,30,out/"tool-version.log")
        if args.mode=="controls":
            record["results"]=controls(out,args.seconds)
        elif args.mode=="cbmc":
            targets=json.loads((HERE/"cbmc_targets.json").read_text())
            targets=[x for x in targets if args.group=="all" or args.group==x["group"]]
            record["expected_targets"]=len(targets)
            record["source_sha256"]={str((SRC/(n+".c")).relative_to(ROOT)):digest(SRC/(n+".c")) for n in (*COMMON,*CORE)}
            goto=out/"ecc-check.goto"
            defs=PORTABLE if args.backend=="portable" else ACCELERATED if args.backend=="accelerated" else ()
            cmd=["goto-cc","-std=gnu11","-DNDEBUG","-O0","-I"+str(SRC),*["-D"+d for d in defs],HERE/"cbmc_ecc.c",*[SRC/(n+".c") for n in (*COMMON,*CORE)],"-o",goto,"-pthread"]
            record["compile_command"]=[str(x) for x in cmd]
            code,expired=capture(cmd,out,600,out/"build.log")
            if code!=0 or expired or not goto.is_file():
                record["status"]="build_incomplete"
                record["results"]=[dict(**t,disposition="not_executed_build_incomplete") for t in targets]
                raise SystemExit(2)
            record["carrier_sha256"]=digest(goto)
            def prove(target):
                # No --trace, counterexample export, or automated diagnostic backtracking.
                cmd=["cbmc",goto,"--function",target["entry"],"--unwind","700","--unwinding-assertions","--bounds-check","--pointer-check","--signed-overflow-check","--undefined-shift-check","--div-by-zero-check","--slice-formula"]
                code,log,expired=run(cmd,out,args.seconds)
                return result_entry(dict(**target,command=[str(x) for x in cmd]),code,log,expired,"cbmc")
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                record["results"]=list(pool.map(prove,targets))
        else:
            targets=json.loads((HERE/"binary_targets.json").read_text())
            record["expected_targets"]=len(targets)
            record["source_sha256"]={str((SRC/(n+".c")).relative_to(ROOT)):digest(SRC/(n+".c")) for n in (*COMMON,*CORE)}
            flags=["gcc-14","-std=gnu11","-O2","-g","-DNDEBUG","-ffunction-sections","-fdata-sections","-fno-pie","-I"+str(SRC)]
            defs=PORTABLE if args.backend=="portable" else ACCELERATED if args.backend=="accelerated" else ()
            flags+=["-D"+d for d in defs]
            flags+=["-mavx2","-mbmi2","-mpclmul"] if args.backend=="accelerated" else ["-march=x86-64","-mno-avx"]
            exe=out/"ecc-proof-carrier"
            cmd=[*flags,HERE/"binary_ecc.c",*[SRC/(n+".c") for n in (*COMMON,*CORE)],"-static","-no-pie","-Wl,--gc-sections","-pthread","-lm","-ldl","-o",exe]
            record["compile_command"]=[str(x) for x in cmd]
            code,expired=capture(cmd,out,600,out/"build.log")
            if code!=0 or expired or not exe.is_file():
                record["status"]="build_incomplete"
                record["results"]=[dict(**t,disposition="not_executed_build_incomplete") for t in targets]
                raise SystemExit(2)
            record["carrier_sha256"]=digest(exe)
            record["symbolic_model"]="symbolic synthetic input array; fixed public message and agreement peer; complete call until proof end; actual external dependencies retained; unsupported operations/syscalls prevent proof"
            def prove(target):
                # Use relational checker as a proof gate, not a diagnostic or witness generator.
                with tempfile.TemporaryDirectory(prefix="qsa-proof-") as work:
                    config=Path(work)/"proof.cfg"
                    config.write_text(f"starting from <{target['entry']}>\nwith concrete stack pointer\nsecret global qsa_symbolic_input\nhalt at <qsa_proof_end>\nexplore all\n")
                    cmd=["binsec","-sse","-checkct","-sse-script",config,exe]
                    code,log,expired=run(cmd,work,args.seconds)
                    return result_entry(dict(**target,configuration_sha256=digest(config)),code,log,expired,"binsec")
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                record["results"]=list(pool.map(prove,targets))
        record["status"]="execution_complete_review_pending"
    except Exception as exc:
        record["status"]="runner_incomplete"
        record["error_type"]=type(exc).__name__
    finally:
        for r in record["results"]:
            # Publish only proof disposition, not inputs, behavior differences or diagnostic locations.
            print("PROOF",r["test_id"],r["disposition"],flush=True)
        print("SUMMARY",record["status"],flush=True)
        record["runner_sha256"]=digest(Path(__file__))
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        (out/"SHA256SUMS").write_text("".join(f"{digest(f)}  {f.relative_to(out).as_posix()}\n" for f in sorted(out.rglob("*")) if f.is_file() and f.name!="SHA256SUMS"))
    # Completed execution and completed proofs are deliberately distinct.
    if record["status"]!="execution_complete_review_pending":
        raise SystemExit(1)

if __name__=="__main__":
    main()
