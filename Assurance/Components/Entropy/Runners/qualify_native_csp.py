"""QSA-06 isolated native CSP platform-contract qualification."""
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path
from qualify import BASE, ROOT, SRC

def main():
    compiler, destination = sys.argv[1:3]
    windows = compiler == "msvc"
    out = Path(destination).resolve()
    out.mkdir(parents=True, exist_ok=False)
    harness = Path(__file__).resolve().parents[1] / "Harness/csp_native_contract.c"
    sources = [SRC / "memutils.c", SRC / "intutils.c"]
    record = {"schema_version": "1.0", "campaign": "QSA-06A native CSP contract",
              "source_commit": BASE, "assurance_commit": os.getenv("GITHUB_SHA"),
              "workflow_run_id": os.getenv("GITHUB_RUN_ID"),
              "workflow_run_attempt": os.getenv("GITHUB_RUN_ATTEMPT"),
              "platform": platform.platform(), "compiler": compiler, "status": "incomplete",
              "scope": "Actual CSP implementation with a synthetic native API response in an isolated test translation unit.",
              "commands": [], "results": []}

    def run(args, name, allowed=(0,)):
        log = out / (name + ".log")
        entry = {"argv": args, "cwd": str(out), "log": log.name}
        record["commands"].append(entry)
        with log.open("wb") as stream:
            process = subprocess.run(args, cwd=out, stdout=stream, stderr=subprocess.STDOUT, timeout=180)
        entry["exit_code"] = process.returncode
        content = log.read_text(errors="replace")
        if process.returncode not in allowed:
            print(content[-10000:], flush=True)
            raise RuntimeError(name + " exit " + str(process.returncode))
        return content

    try:
        run(["git", "-C", str(ROOT), "diff", "--exit-code", BASE, "HEAD",
             "--", "Source", "CMakeLists.txt", "cmake"], "protected-source-check")
        record["source_sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                   for p in [*sorted(SRC.glob("*.h")), *sources, SRC / "csp.c", harness]}
        run(["cl", "/Bv"] if windows else ["clang", "--version"], "compiler-version",
            (0, 2) if windows else (0,))
        run(["systeminfo"] if windows else ["sysctl", "-a"], "host-inventory")
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1"
        os.environ["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        for mode in ("release", "sanitizer"):
            exe = out / ("native-" + mode + (".exe" if windows else ""))
            files = [str(harness), *map(str, sources)]
            if windows:
                extra = ["/fsanitize=address", "/Zi"] if mode == "sanitizer" else []
                args = ["cl", "/nologo", "/std:c11", "/O2", "/DNDEBUG",
                        "/D_CRT_SECURE_NO_WARNINGS", "/Gy", "/I" + str(SRC),
                        *extra, *files, "/Fe:" + str(exe), "/link", "/INCREMENTAL:NO",
                        "/OPT:REF", "Bcrypt.lib", "Advapi32.lib"]
            else:
                extra = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                         "-fno-omit-frame-pointer"] if mode == "sanitizer" else []
                args = ["clang", "-std=gnu11", "-O2", "-g", "-DNDEBUG",
                        "-ffunction-sections", "-fdata-sections", "-I" + str(SRC),
                        *extra, *files, "-pthread", "-lm", "-Wl,-dead_strip", "-o", str(exe)]
            run(args, mode + "-build")
            log = run([str(exe)], mode + "-run", (0, 1))
            rows = re.findall(r"^(PASS|FAIL|NOT_APPLICABLE) (QSA-\S+) (.*)$", log, re.M)
            print(log, flush=True)
            record["results"].append({"mode": mode, "binary_sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
                                      "tests": [{"status": s.lower(), "id": i, "description": d}
                                                for s, i, d in rows]})
            expected = {"QSA-CSP-NATIVE-001": "PASS", "QSA-CSP-NATIVE-002": "PASS" if windows else "NOT_APPLICABLE"}
            if len(rows) != 2 or {i: s for s, i, _ in rows} != expected:
                raise RuntimeError("Platform contract register mismatch")
            if record["commands"][-1]["exit_code"] != 0 or "SUMMARY 0 failed" not in log:
                raise RuntimeError("Inconsistent execution result")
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
        print(json.dumps({k: record[k] for k in ("status", "results", "error") if k in record}, indent=2), flush=True)
    return 0 if record["status"] == "executed_review_pending" else 1

if __name__ == "__main__":
    sys.exit(main())
