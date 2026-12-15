"""Run independently compiled utility timing screens using public fixture classes."""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
SRC = ROOT / "Source/QSC"
BASE = "4889ff080750cbbe490b18253040201a38863736"


def main():
    compiler, dudect, destination = sys.argv[1:4]
    out = Path(destination).resolve()
    out.mkdir(parents=True, exist_ok=False)
    cc = {"gcc": "gcc-14", "clang": "clang-18"}[compiler]
    record = {
        "schema_version": "1.0",
        "source_commit": BASE,
        "assurance_commit": os.getenv("GITHUB_SHA"),
        "run_id": os.getenv("GITHUB_RUN_ID"),
        "compiler": compiler,
        "scope": "Dedicated scalar fixed-length timing screens with synthetic zero/nonzero input classes",
        "status": "incomplete",
        "commands": [],
        "tests": [],
    }

    def run(args, name):
        item = {"argv": args, "log": name + ".log"}
        record["commands"].append(item)
        log = out / item["log"]
        with log.open("wb") as stream:
            result = subprocess.run(args, cwd=out, stdout=stream, stderr=subprocess.STDOUT, timeout=900)
        item["exit_code"] = result.returncode
        if result.returncode:
            raise RuntimeError(name + " failed: " + log.read_text(errors="replace")[-1000:])
        return log.read_text(errors="replace")

    def target(number, name, control=False):
        result = {"id": "QSA-13A-CT-%03d" % number, "name": name, "status": "inconclusive"}
        try:
            exe = out / name
            trace = out / (name + ".bin")
            flags = [
                "-std=gnu11", "-O2", "-DNDEBUG", "-march=x86-64",
                "-mno-aes", "-mno-avx", "-mno-avx2", "-mno-avx512f",
                "-I" + str(SRC), "-I" + str(Path(dudect).resolve() / "src"),
                "-DQSA_TIMING_TARGET=" + str(number),
            ]
            flags += ["-fno-tree-vectorize"] if compiler == "gcc" else ["-fno-vectorize", "-fno-slp-vectorize"]
            run([cc, *flags, str(HERE / "timing.c"), str(SRC / "memutils.c"),
                 str(SRC / "intutils.c"), "-lm", "-pthread", "-o", str(exe)], name + "-build")
            result["binary_sha256"] = hashlib.sha256(exe.read_bytes()).hexdigest()
            run(["objdump", "-dr", str(exe)], name + "-disassembly")
            log = run([str(exe), str(trace)], name)
            m = re.search(r"^QSA_RESULT (\d+) (\d+) (\d+) (\d+) (\d+) (\d+) (\S+) (\d+)$", log, re.M)
            if not m or int(m[1]) != number:
                raise RuntimeError("Measurement record missing")
            samples = int(m[3]) + int(m[4])
            tv = float(m[7])
            detected = int(m[8]) == 1
            good = (detected and tv >= 10) if number == 0 else (not detected and tv < 10 and samples >= 900000)
            result.update(samples=samples, max_abs_t=tv, detected=detected, trace=trace.name,
                          status=("control_qualified" if control else "no_timing_difference_detected") if good else "review_required")
        except Exception as exc:
            result["error"] = str(exc)
        record["tests"].append(result)
        print(json.dumps(result), flush=True)

    try:
        run(["git", "-C", str(ROOT), "diff", "--exit-code", BASE, "HEAD", "--", "Source", "CMakeLists.txt"], "protected-source-check")
        run([cc, "--version"], "compiler")
        (out / "cpuinfo.log").write_text(Path("/proc/cpuinfo").read_text())
        target(0, "positive-control", True)
        target(1, "negative-control", True)
        target(2, "memory-equality")
        target(3, "integer-verify")
        target(4, "conditional-move")
        target(5, "erase")
        controls = record["tests"][:2]
        targets = record["tests"][2:]
        record["controls_qualified"] = all(x["status"] == "control_qualified" for x in controls)
        record["status"] = "screening_completed" if record["controls_qualified"] and all(x["status"] == "no_timing_difference_detected" for x in targets) else "review_required"
    except Exception as exc:
        record["error"] = str(exc)
    finally:
        record["artifacts"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.iterdir()) if p.is_file()}
        (out / "results.json").write_text(json.dumps(record, indent=2) + "\n")
    return 0 if record["status"] == "screening_completed" else 1


if __name__ == "__main__":
    sys.exit(main())
