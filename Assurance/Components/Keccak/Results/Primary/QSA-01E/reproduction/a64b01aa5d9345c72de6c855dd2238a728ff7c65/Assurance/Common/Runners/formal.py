"""Execute scoped CBMC or BINSEC campaigns with qualified controls and evidence."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    spec = json.loads(Path(sys.argv[1]).read_text())
    profile = json.loads((ROOT/spec["profile"]).read_text())
    mode = sys.argv[2]
    config = spec[mode]
    out = Path(sys.argv[3]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = ROOT/"Source/QSC"
    harness = ROOT/config["harness"]
    record = {"schema_version":"0.1","component":spec["component"],"engine":mode,
              "engine_version_requested":config["version"],"source_commit":profile["source_commit"],
              "assurance_commit":os.getenv("GITHUB_SHA"),"workflow_run_id":os.getenv("GITHUB_RUN_ID"),
              "workflow_run_attempt":os.getenv("GITHUB_RUN_ATTEMPT"),
              "timestamp":datetime.now(timezone.utc).isoformat(),"environment":platform.platform(),
              "architecture":"x86_64","backend":"scalar","harness_sha256":sha(harness),
              "status":"blocked","commands":[],"tests":[]}
    env = os.environ.copy()
    env.update(LC_ALL="C", TERM="dumb", NO_COLOR="1")

    def execute(args, name, timeout=600):
        log = out/(name+".log")
        err = out/(name+".stderr")
        item = {"argv":args,"cwd":str(out),"log":log.name,"stderr":err.name,"exit_code":None}
        record["commands"].append(item)
        with log.open("wb") as f, err.open("wb") as e:
            try:
                p = subprocess.run(args,cwd=out,stdout=f,stderr=e,timeout=timeout,check=False,env=env)
                item["exit_code"] = p.returncode
            except subprocess.TimeoutExpired:
                item["status"] = "timeout"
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
                str(harness),*[str(source/s) for s in profile["sources"]]]
        command,log,err = execute(args,tid,timeout=600)
        result = {"id":tid,"entry":entry,"expected":expected,"status":"inconclusive","exit_code":command["exit_code"],
                  "log":log.name,"unwind":config["unwind"]}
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
        except (ValueError,TypeError,KeyError) as exc:
            result["parse_error"]=str(exc)
        return result

    def binsec_test(test,binary):
        tid,entry,expected = test
        script = out/(tid+".ini")
        script.write_text("starting from <"+entry+">\nwith concrete stack pointer\nsecret global "+config["secret_global"]+"\nhalt at <"+config["halt_symbol"]+">\nexplore all\n")
        stats = out/(tid+".toml")
        args = ["binsec","-sse","-checkct","-smt-solver","z3","-sse-depth",str(config["depth"]),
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
            for test in config["tests"]:
                record["tests"].append(cbmc_test(test))
        elif mode=="binsec":
            version,err=require(["binsec","-version"],"binsec-version")
            if config["version"] not in (version.read_text()+err.read_text()):
                raise RuntimeError("Unexpected BINSEC version")
            require(["z3","--version"],"z3-version")
            require([profile["compiler"],"--version"],"gcc-version")
            binary=out/"ct-verification"
            flags=["-std=gnu11","-O2","-g","-march=x86-64","-mtune=generic","-mno-avx","-mno-avx2","-mno-avx512f","-mno-aes","-fno-tree-vectorize","-fno-pie","-no-pie","-static","-I"+str(source)]
            require([profile["compiler"],*flags,str(harness),*[str(source/s) for s in profile["sources"]],"-pthread","-o",str(binary)],"binary-build")
            record["binary_sha256"]=sha(binary)
            require(["objdump","-d","-w",str(binary)],"binary-disassembly")
            record["verification_scope"]=config.get("verification_scope","Dedicated GCC scalar binary; all 25 state lanes symbolic secret, fixed public 24 rounds, fixed buffer/stack addresses; BINSEC relational execution from named entry to halt point")
            for test in config["tests"]:
                record["tests"].append(binsec_test(test,binary))
        else:
            raise RuntimeError("Unknown mode")
        controls = record["tests"][:2]
        targets = record["tests"][2:]
        record["controls_qualified"]=len(controls)==2 and all(t["status"]=="control_qualified" for t in controls)
        record["status"]="verified" if record["controls_qualified"] and targets and all(t["status"]=="verified" for t in targets) else "review_required"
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
    return 0 if record["status"]=="verified" else 1


if __name__=="__main__":
    sys.exit(main())
