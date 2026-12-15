"""Execute isolated RDP instruction contracts with release and sanitizer builds."""
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

from qualify import BASE, ROOT, SRC

IDS = {"QSA-RDP-FAULT-001", "QSA-RDP-FAULT-002", "QSA-RDP-FAULT-003"}


def main():
    compiler, destination = sys.argv[1:3]
    cc = {"gcc": "gcc-14", "clang": "clang-18"}[compiler]
    out = Path(destination).resolve()
    out.mkdir(parents=True, exist_ok=False)
    harness = Path(__file__).resolve().parents[1] / "Harness/rdp_fixture_test.c"
    sources = [SRC / (name + ".c") for name in ("rdp", "memutils", "intutils")]
    fixture = harness.with_name("rdp_fixture.h")
    record = {
        "schema_version": "1.0", "campaign": "QSA-06A RDP isolated instruction contracts",
        "source_commit": BASE, "assurance_commit": os.getenv("GITHUB_SHA"),
        "workflow_run_id": os.getenv("GITHUB_RUN_ID"),
        "workflow_run_attempt": os.getenv("GITHUB_RUN_ATTEMPT"),
        "compiler": compiler, "platform": platform.platform(),
        "architecture": platform.machine(), "status": "incomplete",
        "scope": "Linux x86-64 synthetic instruction and CPU-query boundary; unmodified rdp.c. Not native entropy evidence.",
        "commands": [], "results": []
    }

    def run(args, name, allowed=(0,)):
        log = out / (name + ".log")
        item = {"argv": args, "cwd": str(out), "log": log.name}
        record["commands"].append(item)
        print("[START]", name, flush=True)
        with log.open("wb") as stream:
            process = subprocess.run(args, cwd=out, stdout=stream,
                                     stderr=subprocess.STDOUT, timeout=180)
        item["exit_code"] = process.returncode
        content = log.read_text(errors="replace")
        if process.returncode not in allowed:
            print(content[-12000:], flush=True)
            raise RuntimeError(name + " exit " + str(process.returncode))
        print("[DONE]", name, flush=True)
        return content

    try:
        run(["git", "-C", str(ROOT), "diff", "--exit-code", BASE, "HEAD",
             "--", "Source", "CMakeLists.txt", "cmake"], "protected-source-check")
        record["source_sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                   for p in [*sorted(SRC.glob("*.h")), *sources, harness, fixture]}
        run([cc, "--version"], "compiler-version")
        (out / "cpuinfo.log").write_text(Path("/proc/cpuinfo").read_text())
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1:detect_leaks=1"
        os.environ["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        common = [cc, "-std=gnu11", "-O2", "-g", "-DNDEBUG", "-march=x86-64",
                  "-mno-avx", "-mrdrnd", "-I" + str(SRC),
                  "-ffunction-sections", "-fdata-sections"]
        linker = ["-pthread", "-lm", "-ldl", "-Wl,--gc-sections"]
        for mode in ("release", "sanitizer"):
            exe = out / ("contracts-" + mode)
            extra = [] if mode == "release" else [
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                "-fno-omit-frame-pointer", "-fno-pie", "-no-pie"]
            obj = out / ("rdp-" + mode + ".o")
            run([*common, *extra, "-include", str(fixture), "-c", str(sources[0]), "-o", str(obj)], mode + "-rdp-object")
            run([*common, *extra, str(harness), *map(str, sources[1:]), str(obj),
                 *linker, "-o", str(exe)], mode + "-build")
            log = run([str(exe)], mode + "-run", (0, 1))
            rows = re.findall(r"^(PASS|FAIL) (QSA-\S+) (.*)$", log, re.M)
            record["results"].append({
                "mode": mode, "binary_sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
                "tests": [{"id": i, "status": s.lower(), "description": d}
                          for s, i, d in rows]})
            print(log, flush=True)
            if len(rows) != len(IDS) or {i for _, i, _ in rows} != IDS:
                raise RuntimeError("Incomplete test register")
            if any(s != "PASS" for s, _, _ in rows):
                raise RuntimeError("Failed test group")
            if record["commands"][-1]["exit_code"] != 0 or "SUMMARY 0 failed" not in log:
                raise RuntimeError("Unexpected test exit")
            if mode == "release":
                run(["objdump", "-d", "-w", str(exe)], "release-disassembly")
        record["status"] = "executed_review_pending"
    except Exception as exc:
        record["error"] = str(exc)
        print("[INCOMPLETE]", exc, flush=True)
    finally:
        record["artifacts"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in sorted(out.iterdir()) if p.is_file()}
        (out / "results.json").write_text(json.dumps(record, indent=2) + "\n")
        (out / "SHA256SUMS").write_text("".join(
            hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n"
            for p in sorted(out.iterdir()) if p.is_file() and p.name != "SHA256SUMS"))
        print(json.dumps({k: record[k] for k in ("status", "results", "error") if k in record},
                         indent=2), flush=True)
    return 0 if record["status"] == "executed_review_pending" else 1


if __name__ == "__main__":
    sys.exit(main())
