"""Dudect campaign and retained-binary instruction inventory, GCC/Linux x86-64."""
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    spec = json.loads(Path(sys.argv[1]).read_text())
    profile = json.loads((ROOT / spec["profile"]).read_text())
    from qualify import BACKENDS
    compiler, backend, variant = sys.argv[5:8]
    if compiler not in ("gcc", "clang") or backend == "arm" or variant not in ("kmac", "hkdf"):
        raise ValueError("Unsupported timing profile")
    flags, required, guard = BACKENDS[backend]
    cpuinfo = Path("/proc/cpuinfo").read_text()
    feature_sets = [set(m.split()) for m in re.findall(r"^flags\s*:\s*(.*)$", cpuinfo, re.M)]
    if required and (not feature_sets or any(not set(required) <= s for s in feature_sets)):
        raise RuntimeError("Runner does not expose selected timing backend CPU features")
    profile["compiler"] = {"gcc": "gcc-14", "clang": "clang-18"}[compiler]
    profile["sources"] = ["aes.c", "intutils.c", "memutils.c", "sha2.c" if variant == "hkdf" else "sha3.c"]
    spec["harness"] = "Assurance/Extensions/AES/aes_timing_extended.c"
    # Retain already accepted scalar core targets rather than re-running them.
    if backend == "scalar":
        spec["tests"] = [t for t in spec["tests"] if t["target"] in (0, 1, 9)]
    for t in spec["tests"]:
        t["id"] = t["id"].replace("QSC-AES-TIMING", "QSC-AES-EXT-TIMING")
        if t["target"] == 8:
            t["name"] = "AES256 GCM/GHASH encryption, 4097-byte public message"
        if t["target"] == 9:
            t["name"] = "HBA256 " + variant.upper() + " encryption"
    out = Path(sys.argv[2]).resolve()
    prior = Path(sys.argv[3]).resolve()
    dudect = Path(sys.argv[4]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    record = {"schema_version":"0.1","component":spec["component"],
              "source_commit":profile["source_commit"],"assurance_commit":os.getenv("GITHUB_SHA"),
              "workflow_run_id":os.getenv("GITHUB_RUN_ID"),"workflow_run_attempt":os.getenv("GITHUB_RUN_ATTEMPT"),
              "timestamp":datetime.now(timezone.utc).isoformat(),"environment":platform.platform(),
              "backend":backend,"compiler_profile":compiler,"hba_profile":variant,"hosted_runner":True,"status":"blocked","commands":[],"tests":[],
              "dudect_commit":spec["dudect_commit"],"prior_run":spec["prior_run"],
              "prior_artifact_id":spec["prior_artifact_id"],
              "measurement_policy":{"classes":"fixed zero versus deterministic pseudorandom; identical public length",
                                    "seed":"0x243f6a8885a308d3","measurements_per_batch":50000,
                                    "maximum_batches":spec["maximum_batches"],"warmup_batches":1,
                                    "tool_threshold":spec["threshold"],"repetitions":1}}
    def run(args, name, timeout=600):
        log = out/(name+".log")
        item = {"argv":args,"log":log.name,"exit_code":None}
        record["commands"].append(item)
        with log.open("wb") as f:
            p = subprocess.run(args,cwd=out,stdout=f,stderr=subprocess.STDOUT,timeout=timeout,check=False)
        item["exit_code"] = p.returncode
        if p.returncode:
            raise RuntimeError("Nonzero exit: "+name)
        return log

    try:
        if platform.machine()!="x86_64" or platform.system()!="Linux":
            raise RuntimeError("Unsupported runner")
        run(["git","-C",str(ROOT),"diff","--exit-code",profile["source_commit"],"HEAD","--","Source","CMakeLists.txt"],"protected-source-check")
        record["source_sha256"] = {s:sha(ROOT/"Source/QSC"/s) for s in profile["sources"]}
        cc = profile["compiler"]
        run([cc,"--version"],"gcc-version")
        run(["objdump","--version"],"objdump-version")
        run(["lscpu"],"processor")
        head = run(["git","-C",str(dudect),"rev-parse","HEAD"],"dudect-revision").read_text().strip()
        if head != spec["dudect_commit"]:
            raise RuntimeError("Unexpected dudect revision")
        record["dudect_header_sha256"] = sha(dudect/"src/dudect.h")
        record["harness_sha256"] = sha(ROOT/spec["harness"])
        if spec["prior_run"] is not None:
            # Bind instruction inventory to the exact prior executable and verify retained file hashes.
            previous = json.loads((prior/"results.json").read_text())
            if previous["source_commit"] != profile["source_commit"] or str(previous["workflow_run_id"]) != str(spec["prior_run"]):
                raise RuntimeError("Prior evidence identity mismatch")
            for name, value in previous["artifacts"].items():
                if Path(name).name != name or sha(prior/name) != value:
                    raise RuntimeError("Prior artifact digest mismatch: "+name)
            binary = prior/"release"
            expected = previous["stages"]["QSC-"+spec["component"].upper()+"-BINARY-001"]["binary_sha256"]
            if sha(binary)!=expected:
                raise RuntimeError("Prior binary identity mismatch")
            full = run(["objdump","-d","-w","-M","intel","--no-show-raw-insn",str(binary)],"retained-binary-disassembly")
            symbols = {}
            current = None
            for line in full.read_text().splitlines():
                m = re.match(r"^[0-9a-f]+ <([^>]+)>:$",line)
                if m:
                    current = m.group(1)
                    symbols[current] = []
                elif current is not None and re.match(r"^\s*[0-9a-f]+:\s+\S",line):
                    symbols[current].append(line.strip())
            prefixes = ("qsc_keccak_permute_p1600c","qsc_keccak_permute_p1600u",
                        "qsc_keccak_permute","qsc_keccak_dispose","qsc_memutils_secure_erase")
            prefixes = tuple(spec.get("binary_symbols", prefixes))
            optional = tuple(spec.get("optional_binary_prefixes", []))
            inventory = []
            for name, insns in symbols.items():
                if not any(name==p or name.startswith(p+".") for p in prefixes+optional):
                    continue
                transfers = []
                addresses = {}
                for i, instruction in enumerate(insns):
                    op = instruction.split(":",1)[1].strip().split(None,1)
                    if op[0].startswith(("j","call","ret","loop")):
                        transfers.append({"instruction":instruction,"preceding":insns[max(0,i-4):i]})
                    for operand in re.findall(r"\[[^\]]+\]",instruction.split("#",1)[0]):
                        addresses[operand] = addresses.get(operand,0)+1
                inventory.append({"symbol":name,"instruction_count":len(insns),
                                  "control_transfers":transfers,"memory_operand_histogram":addresses})
            if not all(any(i["symbol"]==p for i in inventory) for p in prefixes):
                raise RuntimeError("Required binary symbol missing")
            (out/"binary-inventory.json").write_text(json.dumps(inventory,indent=2)+"\n")
            record["binary_inventory"] = {"status":"extracted_review_pending","binary_sha256":expected,
                                          "symbols":[{"symbol":i["symbol"],"instruction_count":i["instruction_count"],
                                                      "transfer_count":len(i["control_transfers"]),
                                                      "address_expression_count":len(i["memory_operand_histogram"])} for i in inventory]}
        else:
            record["binary_inventory"] = {"status":"separate_concurrent_analysis"}
            inventory = []
        # Build timing harness with the same optimization/ISA configuration; retain its distinct binary.
        src = ROOT/"Source/QSC"
        exe = out/"timing"
        flags = ["-std=gnu11", "-O2", "-g", *flags, "-D"+guard,
                 "-I"+str(src), "-I"+str(dudect/"src")]
        if backend == "scalar":
            flags += ["-fno-tree-vectorize"] if compiler == "gcc" else ["-fno-vectorize", "-fno-slp-vectorize"]
        if variant == "hkdf":
            flags += ["-DQSC_HBA_HKDF_EXTENSION", "-DQSA_EXPECT_HKDF"]
        run([cc,*flags,str(ROOT/spec["harness"]),*[str(src/s) for s in profile["sources"]],
             "-pthread","-lm","-o",str(exe)],"timing-build")
        record["timing_binary_sha256"] = sha(exe)
        # Bind the process to one available logical CPU; retain runner CPU details.
        cpu = min(os.sched_getaffinity(0))
        record["logical_cpu"] = cpu
        for test in spec["tests"]:
            item = dict(test)
            record["tests"].append(item)
            raw = out/(test["id"]+".bin")
            log = run(["taskset","-c",str(cpu),str(exe),str(test["target"]),str(raw)],test["id"])
            matches = re.findall(r"^QSA_RESULT (\d+) (\d+) (\d+) (\d+) (\d+) (\d+) (\S+) ([01])$",log.read_text(),re.M)
            if len(matches)!=1:
                raise RuntimeError("Missing or ambiguous timing result")
            target,batches,n0,n1,t0,t1,tval,leak = matches[0]
            batches,n0,n1,t0,t1 = map(int,(batches,n0,n1,t0,t1))
            tv = float(tval)
            if (int(target)!=test["target"] or not math.isfinite(tv) or not 2<=batches<=spec["maximum_batches"]
                or min(n0,n1,t0,t1)<10000 or raw.stat().st_size!=(batches-1)*spec["raw_batch_size"]*9
                or (leak=="0" and batches!=spec["maximum_batches"])):
                raise RuntimeError("Invalid or insufficient timing evidence")
            item.update(batches=batches,raw_class_counts=[n0,n1],selected_test_class_counts=[t0,t1],
                        maximum_test_absolute_t=tv,leakage_detected=leak=="1",
                        raw_trace=raw.name,raw_trace_sha256=sha(raw),
                        status="timing_difference_detected" if leak=="1" else "no_timing_difference_detected")
        pos,neg,*targets = record["tests"]
        controls = pos["leakage_detected"] and not neg["leakage_detected"]
        record["controls_qualified"] = controls
        record["status"] = ("screening_completed" if controls and not any(t["leakage_detected"] for t in targets)
                            else "review_required")
    except Exception as exc:
        record["error"] = str(exc)
    finally:
        record["artifacts"] = {p.name:sha(p) for p in sorted(out.iterdir()) if p.is_file()}
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
        lines=["# "+spec["component"]+" compiled-code and timing evidence","","Source: "+record["source_commit"],
               "","Status: "+record["status"],"",
               "## GitHub-hosted fixed-versus-random timing screening","",
               "| Test | Status | Samples in selected test | Maximum absolute t |","|---|---|---:|---:|"]
        for t in record["tests"]:
            lines.append(f"| {t['id']} | {t.get('status','incomplete')} | {sum(t.get('selected_test_class_counts',[]))} | {t.get('maximum_test_absolute_t','')} |")
        lines += ["","## Compiled-code evidence","","Retained-binary instruction inventory: "+record.get("binary_inventory",{}).get("status","not_run"),
                  "","## Qualification scope","","Fixed-public-length, hosted-runner timing measurements and retained executable instruction inventory."]
        (out/"README.md").write_text("\n".join(lines)+"\n")
        (out/"SHA256SUMS").write_text("".join(sha(p)+"  "+p.name+"\n" for p in sorted(out.iterdir()) if p.is_file() and p.name!="SHA256SUMS"))
        print(json.dumps({k:record[k] for k in ("status","source_commit","tests","binary_inventory","controls_qualified","error") if k in record},indent=2))
        if (out/"binary-inventory.json").exists():
            # Keep control-flow summaries of exact core symbols available to the reviewer.
            for item in inventory:
                print(json.dumps({"symbol":item["symbol"],"control_transfers":item["control_transfers"]},separators=(",",":")))
    return 0 if record["status"]=="screening_completed" else 1


if __name__=="__main__":
    sys.exit(main())
