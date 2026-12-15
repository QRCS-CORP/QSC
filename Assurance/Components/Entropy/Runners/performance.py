"""Record native provider and deterministic-generator performance on actual hosts."""
import hashlib
import json
import os
import platform
import re
import statistics
import subprocess
import sys
from pathlib import Path
from qualify import BASE, ROOT, SRC, SOURCES, BACKENDS

TARGETS = {"CSP", "ACP", "CJP", "RDP", "ETR-mock", "CSG", "HCG", "SecureRandom"}


def main():
    compiler, backend, destination = sys.argv[1:4]
    out = Path(destination).resolve()
    out.mkdir(parents=True, exist_ok=False)
    cc = {"gcc": "gcc-14", "clang": "clang-18", "apple-clang": "clang", "msvc": "cl"}[compiler]
    msvc = compiler == "msvc"
    linux = platform.system() == "Linux"
    flags, required = BACKENDS[backend]
    harness = Path(__file__).resolve().parents[1] / "Harness/randomness_performance.c"
    sources = [SRC / (name + ".c") for name in (*SOURCES, "timerex")]
    record = {"schema_version": "1.0", "campaign": "QSA-06 performance",
              "source_commit": BASE, "assurance_commit": os.getenv("GITHUB_SHA"),
              "workflow_run_id": os.getenv("GITHUB_RUN_ID"),
              "workflow_run_attempt": os.getenv("GITHUB_RUN_ATTEMPT"),
              "compiler": compiler, "backend": backend, "platform": platform.platform(),
              "architecture": platform.machine(), "status": "incomplete",
              "method": "Monotonic elapsed time; five batches per request size after one warm-up. ETR uses a public mock; CSG/HCG/SecureRandom deterministic state. Native outputs not retained.",
              "commands": [], "measurements": []}

    def run(args, name, allowed=(0,), timeout=600):
        log = out / (name + ".log")
        item = {"argv": args, "cwd": str(out), "log": log.name}
        record["commands"].append(item)
        with log.open("wb") as stream:
            process = subprocess.run(args, cwd=out, stdout=stream,
                                     stderr=subprocess.STDOUT, timeout=timeout)
        item["exit_code"] = process.returncode
        contents = log.read_text(errors="replace")
        if process.returncode not in allowed:
            print(contents[-12000:], flush=True)
            raise RuntimeError(name + " exit " + str(process.returncode))
        return contents

    try:
        run(["git", "-C", str(ROOT), "diff", "--exit-code", BASE, "HEAD",
             "--", "Source", "CMakeLists.txt", "cmake"], "protected-source-check")
        record["source_sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                   for p in [*sorted(SRC.glob("*.h")), *sources, harness]}
        if linux:
            cpu = Path("/proc/cpuinfo").read_text()
            (out / "cpuinfo.log").write_text(cpu)
            features = [set(x.split()) for x in re.findall(r"^(?:flags|Features)\s*:\s*(.*)$", cpu, re.M)]
            if required and (not features or any(not set(required) <= x for x in features)):
                record["status"] = "unsupported_runner_cpu"
                raise RuntimeError("Required CPU features unavailable")
        elif msvc:
            run(["systeminfo"], "host-inventory")
        else:
            run(["sysctl", "-a"], "host-inventory")
        run([cc, "/Bv"] if msvc else [cc, "--version"], "compiler-version", (0, 2) if msvc else (0,))
        exe = out / ("performance.exe" if msvc else "performance")
        files = [str(harness), *map(str, sources)]
        if msvc:
            args = [cc, "/nologo", "/std:c11", "/O2", "/DNDEBUG", "/D_CRT_SECURE_NO_WARNINGS",
                    "/Gy", "/I" + str(SRC), *files, "/Fe:" + str(exe), "/link", "/INCREMENTAL:NO",
                    "/OPT:REF", "Bcrypt.lib", "Advapi32.lib", "User32.lib", "Iphlpapi.lib",
                    "Ws2_32.lib", "Shlwapi.lib", "Netapi32.lib", "Psapi.lib", "Crypt32.lib"]
        else:
            linker = ["-pthread", "-lm", "-Wl,--gc-sections", "-ldl"] if linux else [
                "-pthread", "-lm", "-Wl,-dead_strip"]
            args = [cc, "-std=gnu11", "-O2", "-DNDEBUG", "-ffunction-sections", "-fdata-sections",
                    "-I" + str(SRC), *flags, *files, *linker, "-o", str(exe)]
        run(args, "performance-build")
        log = run([str(exe)], "performance-run", (0, 1), 600)
        print(log, flush=True)
        states = re.findall(r"^(PASS|FAIL|UNAVAILABLE) ([A-Za-z0-9-]+)$", log, re.M)
        if len(states) != len(TARGETS) or {target for _, target in states} != TARGETS:
            raise RuntimeError("Incomplete performance target register")
        record["target_status"] = dict((target, status.lower()) for status, target in states)
        groups = {}
        for target, length, batch, index, elapsed in re.findall(
                r"^PERF ([A-Za-z0-9-]+) (\d+) (\d+) (\d+) (\d+)$", log, re.M):
            key = (target, int(length))
            groups.setdefault(key, []).append({"batch": int(batch), "index": int(index),
                                                "elapsed_ns": int(elapsed)})
        for target, status in record["target_status"].items():
            if status == "unavailable" and target not in {"RDP", "CJP"}:
                raise RuntimeError("Mandatory target unavailable")
            if status == "fail":
                raise RuntimeError("Failed target: " + target)
            if status != "pass":
                continue
            lengths = (64, 344) if target == "CSG" else (64, 4096)
            for length in lengths:
                samples = groups.get((target, length), [])
                if len(samples) != 5 or {s["index"] for s in samples} != set(range(5)):
                    raise RuntimeError("Incomplete sample register: " + target)
                if any(s["elapsed_ns"] <= 0 or s["batch"] <= 0 for s in samples):
                    raise RuntimeError("Invalid sample")
                ns = [s["elapsed_ns"] / s["batch"] for s in samples]
                median = statistics.median(ns)
                record["measurements"].append({
                    "target": target, "length_bytes": length, "samples": samples,
                    "median_ns_per_operation": median, "min_ns_per_operation": min(ns),
                    "max_ns_per_operation": max(ns),
                    "median_mib_per_second": (length * 1e9 / median) / (1024 * 1024)})
        if record["commands"][-1]["exit_code"] != 0 or "SUMMARY 0 failed" not in log:
            raise RuntimeError("Inconsistent performance result")
        record["binary_sha256"] = hashlib.sha256(exe.read_bytes()).hexdigest()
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
        print(json.dumps({k: record[k] for k in ("status", "target_status", "measurements", "error") if k in record},
                         indent=2), flush=True)
    return 0 if record["status"] == "executed_review_pending" else 1


if __name__ == "__main__":
    sys.exit(main())
