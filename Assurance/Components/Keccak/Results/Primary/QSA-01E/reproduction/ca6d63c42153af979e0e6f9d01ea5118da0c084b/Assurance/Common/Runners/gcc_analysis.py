"""Reusable GCC static-analysis, coverage and disassembly evidence collection."""
import gzip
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


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    spec = json.loads(Path(sys.argv[1]).read_text())
    profile = json.loads((ROOT / spec["profile"]).read_text())
    out = Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = ROOT / "Source/QSC"
    cc = profile["compiler"]
    gcov = "gcov-14"
    flags = ["-std=gnu11", "-g", "-march=x86-64", "-mtune=generic",
             "-mno-avx", "-mno-avx2", "-mno-avx512f", "-mno-aes",
             "-fno-tree-vectorize", "-I" + str(source)]
    record = {"schema_version": "0.1", "component": spec["component"],
              "source_commit": profile["source_commit"],
              "assurance_commit": os.getenv("GITHUB_SHA"),
              "workflow_run_id": os.getenv("GITHUB_RUN_ID"),
              "workflow_run_attempt": os.getenv("GITHUB_RUN_ATTEMPT"),
              "baseline_workflow_run": spec["baseline_workflow_run"],
              "baseline_artifact": spec["baseline_artifact"],
              "timestamp": datetime.now(timezone.utc).isoformat(),
              "environment": platform.platform(), "backend": "scalar",
              "commands": [], "stages": {}, "pending": spec["pending"],
              "status": "blocked"}

    def execute(args, name, data=None, timeout=600):
        log = out / (name + ".log")
        item = {"argv": args, "cwd": str(out), "log": log.name, "exit_code": None}
        record["commands"].append(item)
        with log.open("wb") as f:
            try:
                p = subprocess.run(args, cwd=out, input=data, stdout=f,
                                   stderr=subprocess.STDOUT, check=False, timeout=timeout)
                item["exit_code"] = p.returncode
            except subprocess.TimeoutExpired:
                item["status"] = "timeout"
                raise RuntimeError("Timed out: " + name)
        if item["exit_code"] != 0:
            raise RuntimeError("Nonzero exit: " + name)
        return log

    def stage(name, function):
        try:
            result = function()
            record["stages"][name] = result
        except Exception as exc:
            record["stages"][name] = {"status": "blocked", "error": str(exc)}

    def diagnostics(log):
        data = json.loads(log.read_text())
        if not isinstance(data, list):
            raise ValueError("Expected GCC JSON diagnostic array")
        return data

    def static_analysis():
        opts = ["-O0", "-fanalyzer", "-fdiagnostics-format=json", "-fdiagnostics-show-option"]
        positive = b"#include <stddef.h>\n/** Intentional null dereference for tool qualification only. */\nvoid fixture(void)\n{\n\tint* p = NULL;\n\t*p = 1;\n}\n"
        negative = b"/** Valid store for tool qualification only. */\nint fixture(void)\n{\n\tint n = 0;\n\tn = 1;\n\treturn n;\n}\n"
        pos = diagnostics(execute([cc,*flags,*opts,"-x","c","-c","-","-o","positive.o"],"analyzer-positive",positive))
        neg = diagnostics(execute([cc,*flags,*opts,"-x","c","-c","-","-o","negative.o"],"analyzer-negative",negative))
        if not any(d.get("option") == "-Wanalyzer-null-dereference" for d in pos):
            raise RuntimeError("Static analyzer positive control not detected")
        if any(d.get("kind") in ("warning","error") for d in neg):
            raise RuntimeError("Static analyzer negative control reported diagnostics")
        results = []
        for filename in spec["static_sources"]:
            log = execute([cc,*flags,*opts,"-Wall","-Wextra","-c",str(source/filename),
                           "-o","static-"+Path(filename).stem+".o"],"static-"+Path(filename).stem)
            ds = diagnostics(log)
            results.append({"source":filename, "diagnostic_count":len(ds),
                            "warning_count":sum(d.get("kind")=="warning" for d in ds),
                            "error_count":sum(d.get("kind")=="error" for d in ds),
                            "log":log.name})
        status = "review_required" if any(r["warning_count"] or r["error_count"] for r in results) else "executed_no_diagnostics"
        return {"status":status,"positive_control":"detected","negative_control":"clean","sources":results,
                "scope":"GCC analyzer diagnostic search, not an exhaustive safety proof"}

    def build_objects(mode, extra):
        names = []
        for filename in profile["sources"]:
            obj = mode+"-"+Path(filename).stem+".o"
            execute([cc,*flags,*extra,"-c",str(source/filename),"-o",obj],mode+"-"+Path(filename).stem+"-build")
            names.append(obj)
        obj = mode+"-harness.o"
        execute([cc,*flags,*extra,"-c",str(ROOT/profile["harness"]),"-o",obj],mode+"-harness-build")
        names.append(obj)
        execute([cc,*extra,*names,"-pthread","-o",mode],mode+"-link")
        return out/mode

    def verify_cases(log):
        matches = re.findall(r"^\[(PASS|FAIL)\] (\S+) (.+)$",log.read_text(),re.M)
        expected = set(profile["tests"])
        if len(matches)!=len(expected) or {i for _,i,_ in matches}!=expected or any(s!="PASS" for s,_,_ in matches):
            raise RuntimeError("Incomplete or failed test inventory")
        return [{"id":i,"name":n,"result":s.lower()} for s,i,n in matches]

    def coverage():
        binary = build_objects("coverage",["-O0","--coverage","-fprofile-abs-path"])
        cases = verify_cases(execute([str(binary)],"coverage-run"))
        gcno = out/("coverage-"+Path(spec["coverage_source"]).stem+".gcno")
        execute([gcov,"-j","-b","-c",str(gcno)],"gcov")
        reports = list(out.glob("*.gcov.json.gz"))
        if not reports:
            raise RuntimeError("Missing gcov JSON")
        matched = []
        for report in reports:
            with gzip.open(report,"rt") as f:
                data = json.load(f)
            matched.extend(file for file in data["files"] if Path(file["file"]).resolve()==source/spec["coverage_source"])
        if len(matched)!=1:
            raise RuntimeError("Expected one exact source coverage record")
        entry = matched[0]
        functions = {f["name"]:f for f in entry["functions"]}
        selected = []
        for name in spec["coverage_symbols"]:
            if name not in functions:
                selected.append({"function":name,"status":"missing"})
                continue
            f = functions[name]
            lines = [line for line in entry["lines"] if line.get("function_name")==name]
            branches = [b for line in lines for b in line.get("branches",[])]
            selected.append({"function":name,"status":"executed" if f["execution_count"] else "not_executed",
                             "execution_count":f["execution_count"],
                             "lines_hit":sum(line["count"]>0 for line in lines),"lines_total":len(lines),
                             "branches_hit":sum(b["count"]>0 for b in branches),"branches_total":len(branches),
                             "unexecuted_lines":[line["line_number"] for line in lines if not line["count"]],
                             "partially_covered_branch_lines":[line["line_number"] for line in lines if any(not b["count"] for b in line.get("branches",[]))]})
        return {"status":"executed" if all(f["status"]=="executed" for f in selected) else "coverage_gap",
                "configuration":"GCC scalar -O0 --coverage (instrumented, not production)",
                "binary_sha256":digest(binary),"cases":cases,"functions":selected,
                "other_functions":[{"name":n,"execution_count":f["execution_count"]} for n,f in functions.items() if n not in spec["coverage_symbols"]],
                "scope":"Measured coverage, no aggregate completeness claim; gaps require disposition"}

    def binary_analysis():
        binary = build_objects("release",["-O2"])
        cases = verify_cases(execute([str(binary)],"release-run"))
        execute(["objdump","-d","-w",str(binary)],"release-disassembly")
        entries = []
        for name in spec["binary_symbols"]:
            log = execute(["objdump","-d","-w","--disassemble="+name,str(binary)],"binary-"+name)
            contents = log.read_text()
            if not re.search(r"^[0-9a-f]+ <"+re.escape(name)+r">:$",contents,re.M):
                entries.append({"symbol":name,"status":"missing","log":log.name})
                continue
            instructions = [line for line in contents.splitlines() if re.match(r"^\s*[0-9a-f]+:\s",line)]
            entries.append({"symbol":name,"status":"disassembled","instruction_count":len(instructions),"log":log.name})
        return {"status":"extracted_review_pending" if all(e["status"]=="disassembled" for e in entries) else "symbol_gap",
                "configuration":"GCC scalar -O2, isolated component executable (not full production library)",
                "binary_sha256":digest(binary),"cases":cases,"symbols":entries,
                "scope":"Instruction extraction only; no secret-independence or erasure proof inferred"}

    try:
        if platform.system()!="Linux" or platform.machine()!="x86_64":
            raise RuntimeError("Unsupported runner")
        execute(["git","-C",str(ROOT),"diff","--exit-code",profile["source_commit"],"HEAD","--","Source","CMakeLists.txt"],"protected-source-check")
        for tool in (cc,gcov,"objdump"):
            execute([tool,"--version"],tool+"-version")
        execute([sys.executable,str(ROOT/profile["reference"])],"reference")
        prefix = "QSC-" + spec["component"].upper()
        if spec["static_sources"]:
            stage(prefix+"-STATIC-001",static_analysis)
        elif spec.get("inherited_static"):
            record["inherited_static"] = spec["inherited_static"]
        else:
            raise RuntimeError("Missing static-analysis scope or inherited evidence")
        stage(prefix+"-COV-001",coverage)
        stage(prefix+"-BINARY-001",binary_analysis)
        statuses = [s["status"] for s in record["stages"].values()]
        record["status"] = "executed_review_pending" if not any(s in ("blocked","symbol_gap","coverage_gap") for s in statuses) else "incomplete"
    except Exception as exc:
        record["error"] = str(exc)
    finally:
        record["artifacts"] = {p.name:digest(p) for p in sorted(out.iterdir()) if p.is_file()}
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        summary = ["# "+spec["component"]+" GCC scalar analysis","", "Status: "+record["status"],
                   "", "Source: "+record["source_commit"],""]
        for name,result in record["stages"].items():
            summary.append("- "+name+": "+result["status"])
        summary += ["","Open obligations: "+", ".join(record["pending"])]
        (out/"README.md").write_text("\n".join(summary)+"\n")
        (out/"SHA256SUMS").write_text("".join(digest(p)+"  "+p.name+"\n" for p in sorted(out.iterdir()) if p.is_file() and p.name!="SHA256SUMS"))
        # Publish only status/aggregate counts to the workflow log, not diagnostic details.
        print(json.dumps({"status":record["status"],"source_commit":record["source_commit"],
                          "stages":{k:{ "status":v["status"], **({"functions":v["functions"]} if "functions" in v else {}),
                                       **({"symbols":v["symbols"]} if "symbols" in v else {}),
                                       **({"sources":v["sources"]} if "sources" in v else {})} for k,v in record["stages"].items()}},indent=2))
    return 0 if record["status"]=="executed_review_pending" else 1


if __name__ == "__main__":
    sys.exit(main())
