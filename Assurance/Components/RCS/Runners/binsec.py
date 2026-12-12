"""Execute scoped CBMC or BINSEC campaigns with qualified controls and evidence."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[4]


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    spec = json.loads(Path(sys.argv[1]).read_text())
    profile = json.loads((ROOT/spec["profile"]).read_text())
    round_profile = sys.argv[4]
    if round_profile not in ("default", "extended"):
        raise ValueError("Invalid round profile")
    profile["defines"] = ["QSC_RCS_EXTENDED_ROUND_COUNTS"] if round_profile == "extended" else []
    mode = sys.argv[2]
    config = spec[mode]
    registered = config["tests"]
    selected_ids = set(os.environ.get("QSA_BINSEC_TARGETS" if mode=="binsec" else "QSA_CBMC_TARGETS", "").split())
    target_ids = {t[0] for t in registered[2:]}
    if not selected_ids <= target_ids:
        raise ValueError("Unknown or non-target test ID: "+", ".join(sorted(selected_ids-target_ids)))
    tests = registered[:2]+[t for t in registered[2:] if not selected_ids or t[0] in selected_ids]
    partial = len(tests)!=len(registered)
    out = Path(sys.argv[3]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = ROOT/"Source/QSC"
    harness = ROOT/config["harness"]
    record = {"schema_version":"0.1","component":spec["component"],"engine":mode,
              "engine_version_requested":config["version"],"source_commit":profile["source_commit"],
              "assurance_commit":os.getenv("GITHUB_SHA"),"workflow_run_id":os.getenv("GITHUB_RUN_ID"),
              "workflow_run_attempt":os.getenv("GITHUB_RUN_ATTEMPT"),
              "timestamp":datetime.now(timezone.utc).isoformat(),"environment":platform.platform(),
              "architecture":"x86_64","backend":"scalar","defines":profile.get("defines",[]),"harness_sha256":sha(harness),
              "status":"blocked","commands":[],"tests":[],
              "registered_targets":sorted(target_ids),"selected_targets":[t[0] for t in tests[2:]],
              "selection_scope":"subset" if partial else "complete"}
    env = os.environ.copy()
    env.update(LC_ALL="C", TERM="dumb", NO_COLOR="1")

    def execute(args, name, timeout=600):
        log = out/(name+".log")
        err = out/(name+".stderr")
        item = {"argv":args,"cwd":str(out),"log":log.name,"stderr":err.name,"exit_code":None}
        record["commands"].append(item)
        started = time.monotonic()
        print(f"[START] {name}; timeout {timeout}s",flush=True)
        with log.open("wb") as f, err.open("wb") as e:
            with subprocess.Popen(args,cwd=out,stdout=f,stderr=e,env=env,start_new_session=True) as proc:
                while True:
                    remaining = timeout-(time.monotonic()-started)
                    try:
                        item["exit_code"] = proc.wait(timeout=max(0,min(30,remaining)))
                        break
                    except subprocess.TimeoutExpired:
                        if remaining<=30:
                            try:
                                os.killpg(proc.pid,signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            proc.wait()
                            item["status"]="timeout"
                            break
                        print(f"[RUNNING] {name}; elapsed {time.monotonic()-started:.0f}s; "
                              f"stdout {log.stat().st_size} bytes, stderr {err.stat().st_size} bytes",flush=True)
        item["elapsed_seconds"] = round(time.monotonic()-started,3)
        print(f"[DONE] {name}; {item.get('status','exit')} {item['exit_code']}; "
              f"elapsed {item['elapsed_seconds']:.1f}s",flush=True)
        return item,log,err

    def require(args,name):
        item,log,err = execute(args,name)
        if item["exit_code"] != 0:
            raise RuntimeError("Execution failed: "+name)
        return log,err

    def cbmc_test(test):
        tid,entry,expected = test
        args = ["cbmc","--gcc","--c11","--arch","x86_64","--os","linux","--little-endian",
                "--function",entry,"--unwind",str(config["unwind"]),"--unwinding-assertions",
                "--bounds-check","--pointer-check","--pointer-overflow-check",
                "--signed-overflow-check","--undefined-shift-check","--div-by-zero-check",
                "--retain-trivial-checks","--json-ui","-I",str(source),
                *["-D"+d for d in profile.get("defines",[])],
                str(harness),*[str(source/s) for s in profile["sources"]]]
        unwindset = config.get("target_unwindset", {}).get(tid, {})
        if unwindset:
            args[1:1] = ["--unwindset", ",".join(f"{loop}:{bound}" for loop,bound in sorted(unwindset.items()))]
        command,log,err = execute(args,tid,timeout=600)
        result = {"id":tid,"entry":entry,"expected":expected,"status":"inconclusive","exit_code":command["exit_code"],
                  "log":log.name,"unwind":config["unwind"],"unwindset":unwindset}
        try:
            data = json.loads(log.read_text())
            properties = [p for block in data if isinstance(block,dict) for p in block.get("result",[])]
            final = [str(b["cProverStatus"]).upper() for b in data if isinstance(b,dict) and "cProverStatus" in b]
            failed = [p for p in properties if p.get("status")=="FAILURE"]
            unknown = [p for p in properties if p.get("status") not in ("SUCCESS","FAILURE")]
            desc = {p.get("description") for p in properties}
            result.update(property_count=len(properties),successful_properties=sum(p.get("status")=="SUCCESS" for p in properties),
                          failed_properties=len(failed),other_properties=len(unknown),tool_status=final)
            if expected=="counterexample":
                if command["exit_code"]==10 and final==["FAILURE"] and len(failed)==1 and failed[0].get("description")=="positive control must fail" and not unknown:
                    result["status"]="control_qualified"
            elif command["exit_code"]==0 and final==["SUCCESS"] and properties and not failed and not unknown:
                required = set()
                if entry.endswith(("initialize","dispose")):
                    required = {"state lane cleared","buffer byte cleared","position cleared"}
                elif entry.endswith("negative"):
                    required = {"negative control identity"}
                required.update(config.get("required_properties", {}).get(entry, []))
                if required<=desc:
                    result["status"]="control_qualified" if entry.endswith("negative") else "verified"
            elif failed:
                result["status"]="review_required"
                result["failed_property_details"] = [{k:p[k] for k in ("property","description","sourceLocation") if k in p} for p in failed]
        except (ValueError,TypeError,KeyError) as exc:
            result["parse_error"]=str(exc)
        return result


    def runtime_dispatch(binary):
        """Capture initialized public static-libc IFUNC slots and x86 dispatch scalars."""
        reloc,_ = require(["readelf","-rW",str(binary)],"runtime-relocations")
        symtab,_ = require(["nm","-S","--defined-only",str(binary)],"runtime-symbols")
        require(["gdb","--version"],"gdb-version")
        slots = {}
        for line in reloc.read_text().splitlines():
            fields = line.split()
            if len(fields) >= 4 and fields[2] == "R_X86_64_IRELATIVE":
                slots[int(fields[0],16)] = {"size":8,"name":"R_X86_64_IRELATIVE","kind":"dispatch"}
        if not slots:
            raise RuntimeError("Static ELF IFUNC relocation register is empty")
        for line in symtab.read_text().splitlines():
            fields = line.split()
            if len(fields)==4 and fields[2] in ("b","B","d","D","r","R") and fields[3].startswith("__x86_"):
                address,size = int(fields[0],16),int(fields[1],16)
                if size in (1,2,4,8):
                    slots.setdefault(address,{"size":size,"name":fields[3],"kind":"public_runtime_scalar"})
        snapshot = out/"runtime-dispatch.json"
        script = out/"runtime-capture.py"
        script.write_text(
            "import gdb, json\n"
            "slots = "+repr(slots)+"\n"
            "result = []\n"
            "for address, item in slots.items():\n"
            "    value = int.from_bytes(bytes(gdb.selected_inferior().read_memory(address,item['size'])),'little')\n"
            "    target = gdb.execute('info symbol '+hex(value),to_string=True).strip() if item['kind']=='dispatch' else None\n"
            "    result.append(dict(item,address=address,value=value,target=target))\n"
            "with open("+repr(str(snapshot))+",'w') as stream:\n"
            "    json.dump(result,stream,indent=2)\n")
        tunables = config["glibc_tunables"]
        require(["gdb","--batch","--nx","--quiet","-ex","set disable-randomization off",
                 "-ex","set environment GLIBC_TUNABLES "+tunables,
                 "-ex","start","-ex","source "+str(script),str(binary)],"runtime-capture")
        values = json.loads(snapshot.read_text())
        if len(values)!=len(slots) or any(v["kind"]=="dispatch" and (v["value"]==0 or not v["target"] or "No symbol matches" in v["target"]) for v in values):
            raise RuntimeError("Unresolved initialized runtime slot")
        record["runtime_dispatch"]={"configuration":tunables,"capture":snapshot.name,
                                    "captured_dispatch_slots":sum(v["kind"]=="dispatch" for v in values),
                                    "captured_public_scalars":sum(v["kind"]=="public_runtime_scalar" for v in values)}
        forbidden = config.get("forbidden_dispatch_substrings", [])
        rejected = [v for v in values if v["kind"]=="dispatch" and any(s.lower() in v["target"].lower() for s in forbidden)]
        for v in values:
            if v["kind"]=="dispatch":
                print(f"[DISPATCH] {v['address']:#x}: {v['target']}",flush=True)
        if rejected:
            raise RuntimeError("Unsupported runtime dispatch: "+", ".join(v["target"] for v in rejected))
        return "".join(f"@[{v['address']:#x}, {v['size']}] := {v['value']:#x}\n" for v in values)

    def binsec_test(test,binary,runtime_init=''):
        tid,entry,expected = test
        script = out/(tid+".ini")
        script.write_text("starting from <"+entry+">\nwith concrete stack pointer\n"+runtime_init+"secret global "+config["secret_global"]+"\nhalt at <"+config["halt_symbol"]+">\nexplore all\n")
        stats = out/(tid+".toml")
        args = ["binsec","-sse","-checkct","-smt-solver",config.get("solver","z3"),"-sse-depth",str(config["depth"]),
                "-sse-timeout",str(config["timeout"]),"-sse-script",str(script),
                "-checkct-stats-file",str(stats),str(binary)]
        command,log,err = execute(args,tid,timeout=config["timeout"]+60)
        contents = log.read_text(errors="replace")+"\n"+err.read_text(errors="replace")
        states = re.findall(r"Program status is\s*:\s*(secure|insecure|unknown)",contents,re.I)
        actual = states[-1].lower() if states else "unknown"
        result = {"id":tid,"entry":entry,"expected":expected,"tool_status":actual,"status":"inconclusive",
                  "exit_code":command["exit_code"],"script":script.name,"log":log.name,
                  "stats":stats.name if stats.exists() else None}
        if command["exit_code"]==0 and len(states)==1:
            if expected=="insecure" and actual=="insecure" and re.search(r"control flow leak",contents,re.I):
                result["status"]="control_qualified"
            elif expected=="secure" and actual=="secure" and stats.is_file() and not re.search(r"Exploration is incomplete",contents,re.I) and re.search(r"[1-9]\d* visited path",contents,re.I) and re.search(r"\d+ / [1-9]\d* memory access checks pass",contents,re.I):
                result["status"]="control_qualified" if entry.endswith("negative") else "verified"
            elif actual=="insecure":
                result["status"]="review_required"
        if command["exit_code"]!=0 or actual=="unknown":
            # Retain a bounded tool diagnostic in the workflow log to support runner repair.
            result["tool_diagnostic"] = (err.read_text(errors="replace") or log.read_text(errors="replace"))[-2000:]
        return result


    def retain_test(result):
        """Retain each completed target independently of the campaign aggregate."""
        path = out/(result["id"]+".result.json")
        path.write_text(json.dumps(result,indent=2)+"\n")
        print(f"[RESULT] {result['id']}: {result['status']}",flush=True)
        return result

    try:
        if platform.system()!="Linux" or platform.machine()!="x86_64":
            raise RuntimeError("Unsupported runner")
        require(["git","-C",str(ROOT),"diff","--exit-code",profile["source_commit"],"HEAD","--","Source","CMakeLists.txt"],"protected-source-check")
        record["source_sha256"]={s:sha(source/s) for s in profile["sources"]}
        if mode=="cbmc":
            version,_=require(["cbmc","--version"],"cbmc-version")
            if config["version"] not in version.read_text():
                raise RuntimeError("Unexpected CBMC version")
            require(["gcc","--version"],"preprocessor-version")
            record["verification_scope"]=config.get("verification_scope","C model: arbitrary 1600-bit states, valid allocated buffers, fixed 24 rounds; initialize/dispose all documented fields; standard and explicit bounds, pointer, signed arithmetic and shift checks")
            for test in tests:
                record["tests"].append(retain_test(cbmc_test(test)))
        elif mode=="binsec":
            version,err=require(["binsec","-version"],"binsec-version")
            if config["version"] not in (version.read_text()+err.read_text()):
                raise RuntimeError("Unexpected BINSEC version")
            require(["z3","--version"],"z3-version")
            require([profile["compiler"],"--version"],"gcc-version")
            binary=out/"ct-verification"
            flags=["-std=gnu11","-O2","-g","-march=x86-64","-mtune=generic","-mno-avx","-mno-avx2","-mno-avx512f","-mno-aes","-fno-tree-vectorize","-fno-pie","-no-pie","-static","-I"+str(source)]
            require([profile["compiler"],*flags,*["-D"+d for d in profile.get("defines",[])],str(harness),*[str(source/s) for s in profile["sources"]],"-pthread","-o",str(binary)],"binary-build")
            record["binary_sha256"]=sha(binary)
            require(["objdump","-d","-w",str(binary)],"binary-disassembly")
            record["verification_scope"]=config.get("verification_scope","Dedicated GCC scalar binary; all 25 state lanes symbolic secret, fixed public 24 rounds, fixed buffer/stack addresses; BINSEC relational execution from named entry to halt point")
            runtime_init = runtime_dispatch(binary) if config.get("capture_runtime_dispatch") else ""
            abi = config.get("x86_64_abi")
            if abi is not None:
                fs_base = int(abi["fs_base"], 0)
                guard_offset = int(abi["stack_guard_offset"], 0)
                guard = int(abi["public_stack_guard"], 0)
                if fs_base != 0x600000000000 or guard_offset != 0x28 or not 0 <= guard < 2**64:
                    raise RuntimeError("Unexpected x86-64 TLS model configuration")
                runtime_init += f"fs_base := {fs_base:#018x}\n"
                runtime_init += f"@[{fs_base+guard_offset:#018x}, 8] := {guard:#018x}\n"
                runtime_init += "df := 0\n"
                record["x86_64_abi"] = abi
                print("[ABI] Concrete disjoint TLS base; initialized public stack guard; DF=0", flush=True)
            for test in tests[:2]:
                record["tests"].append(retain_test(binsec_test(test,binary,runtime_init)))
            workers = min(int(os.environ.get("QSA_BINSEC_WORKERS","1")),len(os.sched_getaffinity(0)),len(tests)-2)
            if workers<1:
                raise RuntimeError("Invalid BINSEC worker count")
            record["target_workers"]=workers
            def run_target(test):
                return retain_test(binsec_test(test,binary,runtime_init))
            print(f"[CAMPAIGN] {len(tests)-2} targets; {workers} independent workers",flush=True)
            with ThreadPoolExecutor(max_workers=workers) as pool:
                record["tests"].extend(pool.map(run_target,tests[2:]))
        else:
            raise RuntimeError("Unknown mode")
        controls = record["tests"][:2]
        targets = record["tests"][2:]
        record["controls_qualified"]=len(controls)==2 and all(t["status"]=="control_qualified" for t in controls)
        record["status"]=("selected_verified" if partial else "verified") if record["controls_qualified"] and targets and len(targets)==len(tests)-2 and all(t["status"]=="verified" for t in targets) else "review_required"
    except Exception as exc:
        record["error"]=str(exc)
    finally:
        record["artifacts"]={p.name:sha(p) for p in sorted(out.iterdir()) if p.is_file()}
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        lines=["# "+spec["component"]+" "+mode.upper()+" verification","","Source: "+record["source_commit"],
               "","Status: "+record["status"],"",record.get("verification_scope",""),"",
               "| Test | Result |","|---|---|"]
        lines.extend("| "+t["id"]+" | "+t["status"]+" |" for t in record["tests"])
        (out/"README.md").write_text("\n".join(lines)+"\n")
        (out/"SHA256SUMS").write_text("".join(sha(p)+"  "+p.name+"\n" for p in sorted(out.iterdir()) if p.is_file() and p.name!="SHA256SUMS"))
        print(json.dumps({k:record[k] for k in ("status","engine","source_commit","tests","controls_qualified","error") if k in record},indent=2))
    return 0 if record["status"] in ("verified","selected_verified") else 1


if __name__=="__main__":
    sys.exit(main())
