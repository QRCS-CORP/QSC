"""QSA-10A/B synthetic-input timing screening and bounded binary checks."""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[4]
sys.path.insert(0,str(ROOT/"Assurance/Common/Runners"))
from qualify_ecc import BASE, COMMON, CORE, PORTABLE, ACCELERATED

SRC=ROOT/"Source/QSC"
HARNESS=ROOT/"Assurance/Components/ECC-P/Harness/timing_ecc.c"

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("compiler",choices=("gcc","clang","msvc","apple-clang"))
    parser.add_argument("backend",choices=("native","portable","accelerated"))
    parser.add_argument("destination",type=Path)
    parser.add_argument("--local-objects",type=Path,help="Reuse the verified objects and release record of an existing local qualification.")
    args=parser.parse_args()
    out=args.destination.resolve()
    out.mkdir(parents=True,exist_ok=False)
    windows=args.compiler=="msvc"
    linux=platform.system()=="Linux"
    arch=platform.machine().lower()
    cc={"gcc":"gcc-14","clang":"clang-18","msvc":"cl","apple-clang":"clang"}[args.compiler]
    if args.local_objects:
        cc={"gcc":"gcc","clang":"clang","msvc":"cl","apple-clang":"clang"}[args.compiler]
    record=dict(campaign="QSA-10A/QSA-10B",source_commit=BASE,runner_commit=os.getenv("GITHUB_SHA"),compiler=args.compiler,backend=args.backend,architecture=arch,platform=platform.platform(),scope="bounded synthetic screening, not binary noninterference proof",pairs_per_screen=512,threshold_absolute_welch_t=4.5,commands=[],screens=[],binary_checks=[],status="incomplete")

    def run(argv,name,cwd=out,accepted=(0,),timeout=1800):
        log=out/(name+".log")
        command=[str(x) for x in argv]
        entry=dict(argv=command,log=log.name)
        record["commands"].append(entry)
        with log.open("wb") as f:
            proc=subprocess.run(command,cwd=cwd,stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
        entry["exit_code"]=proc.returncode
        if proc.returncode not in accepted:
            print(log.read_text(errors="replace")[-5000:],flush=True)
            raise RuntimeError(name+" failed")
        return log.read_text(errors="replace")

    try:
        if args.backend=="accelerated" and arch not in ("x86_64","amd64"):
            raise RuntimeError("Accelerated configuration requires x64")
        if linux and args.backend=="accelerated":
            flags=re.findall(r"^flags\s*:\s*(.*)$",Path("/proc/cpuinfo").read_text(),re.M)
            if not flags or any(not {"avx2","bmi2","pclmulqdq"}<=set(f.split()) for f in flags):
                raise RuntimeError("Requested CPU support unavailable")
        if not args.local_objects:
            run(["git","-C",ROOT,"diff","--exit-code",BASE,"HEAD","--","Source","CMakeLists.txt","cmake"],"protected-source")
        if linux:
            if hasattr(os,"sched_getaffinity"):
                cpus=os.sched_getaffinity(0)
                try:
                    os.sched_setaffinity(0,{min(cpus)})
                    record["affinity"]=sorted(os.sched_getaffinity(0))
                except OSError:
                    record["affinity"]=sorted(cpus)
            record["host_inventory"]="virtualized/shared execution; frequency and interrupt control not established"
        run([cc,"/Bv"] if windows else [cc,"--version"],"compiler-version",accepted=(0,2) if windows else (0,))
        if windows:
            flags=[cc,"/nologo","/std:c11","/O2","/DNDEBUG","/D_CRT_SECURE_NO_WARNINGS","/Gy","/I"+str(SRC)]
            link_flags=[cc,"/nologo"]
            linker=["/link","/INCREMENTAL:NO","/OPT:REF","/STACK:8388608","Bcrypt.lib","Advapi32.lib","Psapi.lib","User32.lib","Ws2_32.lib","Iphlpapi.lib","Shlwapi.lib","Netapi32.lib","Crypt32.lib"]
            if args.backend=="accelerated":
                flags+=["/arch:AVX2"]
        else:
            flags=[cc,"-std=gnu11","-O2","-g","-DNDEBUG","-ffunction-sections","-fdata-sections","-I"+str(SRC)]
            link_flags=[cc]
            linker=["-pthread","-lm","-Wl,--gc-sections","-ldl"] if linux else ["-pthread","-lm","-Wl,-dead_strip"]
            if arch in ("x86_64","amd64"):
                flags+=["-mavx2","-mbmi2","-mpclmul"] if args.backend=="accelerated" else ["-march=x86-64","-mno-avx"]
        defs=PORTABLE if args.backend=="portable" else ACCELERATED if args.backend=="accelerated" else ()
        flags+=[("/D" if windows else "-D")+d for d in defs]
        record["compiler_flags"]=flags
        ext=".obj" if windows else ".o"
        core=out/"Objects"
        core.mkdir()

        def compile_one(source,dest):
            cmd=[*flags,"/c",source,"/Fo:"+str(dest)] if windows else [*flags,"-c",source,"-o",dest]
            run(cmd,"compile-"+source.stem)
            return dest

        objects=[]
        if args.local_objects:
            prior=args.local_objects.resolve()
            previous=json.loads((prior/"results.json").read_text())
            if previous["source_commit"]!=BASE or previous["backend"]!=args.backend or previous["profile"]!="release" or previous["compiler"]!=args.compiler or previous["status"]!="executed_review_pending":
                raise ValueError("Local qualification record incompatible")
            checks=dict(line.split("  ",1)[::-1] for line in (prior/"SHA256SUMS").read_text().splitlines())
            for name in (*COMMON,*CORE):
                path=prior/"Objects"/(name+ext)
                if digest(path)!=checks["Objects/"+path.name]:
                    raise ValueError("Object digest mismatch: "+path.name)
                copy=core/path.name
                shutil.copyfile(path,copy)
                objects.append(copy)
            for name,hash_ in previous["source_sha256"].items():
                path=ROOT/name
                if name.startswith("Source/") and digest(path)!=hash_:
                    raise ValueError("Source digest mismatch: "+name)
            record["local_object_source_record_sha256"]=digest(prior/"results.json")
        else:
            for name in (*COMMON,*CORE):
                objects.append(compile_one(SRC/(name+".c"),core/(name+ext)))
        obj=compile_one(HARNESS,core/("timing_ecc"+ext))
        exe=out/("timing-ecc.exe" if windows else "timing-ecc")
        cmd=[*link_flags,*objects,obj]
        cmd+=["/Fe:"+str(exe),*linker] if windows else [*linker,"-o",exe]
        run(cmd,"link")
        record["binary_sha256"]=digest(exe)
        record["harness_sha256"]=digest(HARNESS)
        record["objects_sha256"]={p.name:digest(p) for p in (*objects,obj)}

        # Inspect only the two bounded scalar-mask helpers, not entire secret-dependent call graphs.
        if linux and shutil.which("objdump"):
            run(["objdump","--version"],"objdump-version")
            for label,name,symbol in (("25519","ed25519","qsc_sc25519_clamp"),("448","ed448","qsc_sc448_clamp")):
                path=core/(name+ext)
                completed=subprocess.run(["objdump","-d","--no-show-raw-insn","--disassemble="+symbol,str(path)],capture_output=True,text=True,check=True)
                assembly=completed.stdout
                section=re.search(r"<"+re.escape(symbol)+r">:\n((?:[^\n]+\n)+)",assembly)
                instructions=re.findall(r"^\s*[0-9a-f]+:\s+(\S+)(?:\s+([^\n]*))?$",section.group(1),re.M) if section else []
                allowed={"mov","movb","movzbl","movzx","and","andb","or","orb","ret","retq","nop","endbr64","ldrb","strb","orr","bti"}
                # x86-64 SysV and AArch64 first argument registers; base-plus-constant accesses only.
                def fixed_access(operand):
                    operand=operand.split("# ",1)[0]
                    if "(" in operand:
                        return all(re.fullmatch(r"%rdi",x) for x in re.findall(r"\(([^)]*)\)",operand))
                    if "[" in operand:
                        return all(re.fullmatch(r"x0(?:,\s*#(?:0x[0-9a-f]+|[0-9]+))?",x) for x in re.findall(r"\[([^]]*)\]",operand))
                    return True
                clean=bool(instructions) and instructions[-1][0] in {"ret","retq"} and all(m in allowed and fixed_access(o or "") for m,o in instructions)
                record["binary_checks"].append(dict(test_id="QSA-"+label+"-BIN-MASK-001",scope="bounded standalone clamp helper only",object_sha256=digest(path),disassembly_sha256=hashlib.sha256(assembly.encode()).hexdigest(),instruction_count=len(instructions),status="fixed_control_and_address_screen_pass" if clean else "review_required"))
                print("BIN",label,record["binary_checks"][-1]["status"],flush=True)
        else:
            record["binary_checks"].append(dict(status="not_executed",reason="GNU objdump inspection restricted to Linux"))
        log=run([exe],"timing",timeout=1800)
        print(log,flush=True)
        for name,pairs,disposition in re.findall(r"^SCREEN (QSA-[A-Z0-9-]+) pairs=(\d+) disposition=(\w+)$",log,re.M):
            record["screens"].append(dict(test_id=name,pairs=int(pairs),disposition=disposition))
        if len(record["screens"])!=20 or len({r["test_id"] for r in record["screens"]})!=20 or any(r["pairs"]!=512 for r in record["screens"]) or "SUMMARY 0 execution failures" not in log:
            raise RuntimeError("Incomplete timing test execution")
        record["status"]="executed_review_pending"
    except Exception as exc:
        record["error"]=str(exc)
        raise
    finally:
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        (out/"SHA256SUMS").write_text("".join(f"{digest(f)}  {f.relative_to(out).as_posix()}\n" for f in sorted(out.rglob("*")) if f.is_file() and f.name!="SHA256SUMS"))

if __name__=="__main__":
    main()
