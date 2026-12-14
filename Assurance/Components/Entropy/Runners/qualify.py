"""QSA-06 coordinated native qualification runner.

Each profile records actual commands, exit status, source digests, named tests
and binary/log checksums. Native entropy bytes are never retained.
"""
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[2]
SRC = ROOT / "Source/QSC"
BASE = "4889ff080750cbbe490b18253040201a38863736"
SOURCES = ("acp", "cjp", "csp", "etr", "rdp", "csg", "hcg", "secrand",
           "sha2", "sha3", "intutils", "memutils", "async", "sysutils",
           "cpuidex", "consoleutils", "stringutils")
TESTS = {
    "provider": (HERE / "Harness/provider_qualification.c",
                 {f"QSA-ENTROPY-FUNC-{i:03}" for i in range(1, 7)} |
                 {"QSA-ENTROPY-TSAN-001"}),
    "generator": (HERE.parent / "CSG/Harness/generator_qualification.c",
                  {f"QSA-{name}-FUNC-{i:03}" for name in ("CSG", "HCG") for i in range(1, 4)} |
                  {"QSA-SECURERANDOM-FUNC-001", "QSA-SECURERANDOM-TSAN-001"})
}
OPTIONAL = {"QSA-ENTROPY-FUNC-004", "QSA-ENTROPY-FUNC-005"}
BACKENDS = {
    "scalar": (["-march=x86-64", "-mno-avx", "-mno-rdrnd"], []),
    "rdrand": (["-march=x86-64", "-mno-avx", "-mrdrnd"], ["rdrand"]),
    "avx2": (["-mavx2", "-mbmi2", "-mrdrnd"], ["avx2", "bmi2", "rdrand"]),
    "avx512": (["-mavx2", "-mbmi2", "-mavx512f", "-mavx512bw", "-mavx512dq",
                "-mavx512vl", "-mrdrnd"], ["avx2", "bmi2", "avx512f", "avx512bw",
                                           "avx512dq", "avx512vl", "rdrand"]),
    "arm": ([], []),
    "native": ([], []),
}


def main():
    compiler, backend, profile, destination = sys.argv[1:5]
    out = Path(destination).resolve()
    out.mkdir(parents=True, exist_ok=False)
    msvc = compiler == "msvc"
    linux = platform.system() == "Linux"
    cc = {"gcc": "gcc-14", "clang": "clang-18", "apple-clang": "clang", "msvc": "cl"}[compiler]
    flags, required = BACKENDS[backend]
    record = {"schema_version": "1.0", "campaign": "QSA-06A/QSA-06B",
              "source_commit": BASE, "assurance_commit": os.getenv("GITHUB_SHA"),
              "workflow_run_id": os.getenv("GITHUB_RUN_ID"),
              "workflow_run_attempt": os.getenv("GITHUB_RUN_ATTEMPT"),
              "platform": platform.platform(), "architecture": platform.machine(),
              "compiler": compiler, "backend": backend, "profile": profile,
              "status": "incomplete", "commands": [], "results": []}

    def run(args, name, accepted=(0,), timeout=600):
        log = out / (name + ".log")
        entry = {"argv": args, "cwd": str(out), "log": log.name}
        record["commands"].append(entry)
        print("[START]", name, flush=True)
        try:
            with log.open("wb") as stream:
                process = subprocess.run(args, cwd=out, stdout=stream,
                                         stderr=subprocess.STDOUT, timeout=timeout)
            entry["exit_code"] = process.returncode
        except subprocess.TimeoutExpired:
            entry["timeout_seconds"] = timeout
            raise
        contents = log.read_text(errors="replace")
        if process.returncode not in accepted:
            print(contents[-12000:], flush=True)
            raise RuntimeError(f"{name}: exit {process.returncode}")
        print("[DONE]", name, flush=True)
        return contents

    try:
        run(["git", "-C", str(ROOT), "diff", "--exit-code", BASE, "HEAD", "--",
             "Source", "CMakeLists.txt", "cmake"], "protected-source-check")
        record["source_sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                   for p in sorted(SRC.glob("*.h"))}
        sources = [SRC / (name + ".c") for name in SOURCES]
        record["source_sha256"].update({p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                        for p in sources})
        if linux:
            cpu = Path("/proc/cpuinfo").read_text()
            (out / "cpuinfo.log").write_text(cpu)
            features = [set(x.split()) for x in re.findall(r"^(?:flags|Features)\s*:\s*(.*)$", cpu, re.M)]
            if required and (not features or any(not set(required) <= x for x in features)):
                record["status"] = "unsupported_runner_cpu"
                raise RuntimeError("Requested CPU feature set is not available")
        elif msvc:
            run(["systeminfo"], "host-inventory")
        else:
            run(["sysctl", "-a"], "host-inventory")
        run([cc, "/Bv"] if msvc else [cc, "--version"], "compiler-version", (0, 2) if msvc else (0,))
        run([sys.executable, str(HERE.parent / "CSG/References/reference.py"), str(out)], "references")
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1:detect_leaks=1" if linux else "halt_on_error=1"
        os.environ["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        os.environ["TSAN_OPTIONS"] = "halt_on_error=1"
        if msvc:
            common = [cc, "/nologo", "/std:c11", "/O2", "/DNDEBUG", "/D_CRT_SECURE_NO_WARNINGS",
                      "/Gy", "/Z7", "/I" + str(SRC), "/I" + str(out)]
            linker = ["Bcrypt.lib", "Advapi32.lib", "User32.lib", "Iphlpapi.lib",
                      "Ws2_32.lib", "Shlwapi.lib", "Netapi32.lib", "Psapi.lib", "Crypt32.lib"]
        else:
            common = [cc, "-std=gnu11", "-O2", "-g", "-DNDEBUG", "-ffunction-sections",
                      "-fdata-sections", "-I" + str(SRC), "-I" + str(out), *flags]
            linker = ["-pthread", "-lm"]
            if linux:
                linker += ["-Wl,--gc-sections", "-ldl"]
            elif platform.system() == "Darwin":
                linker += ["-Wl,-dead_strip"]
            run([*common, "-dM", "-E", str(TESTS["provider"][0])], "compiled-macros")

        def build(kind, mode):
            harness, expected = TESTS[kind]
            exe = out / (kind + "-" + mode + (".exe" if msvc else ""))
            files = [str(harness), *map(str, sources)]
            if msvc:
                extra = ["/fsanitize=address", "/Zi"] if mode == "sanitizer" else []
                args = [*common, *extra, *files, "/Fe:" + str(exe), "/link",
                        "/INCREMENTAL:NO", "/OPT:REF", "/MAP:" + str(exe.with_suffix(".map")),
                        "/DEBUG:FULL", "/PDB:" + str(exe.with_suffix(".pdb")), *linker]
            else:
                extra = []
                if mode == "sanitizer":
                    extra = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
                elif mode == "thread":
                    extra = ["-fsanitize=thread", "-fno-omit-frame-pointer"]
                elif mode == "coverage":
                    extra = ["--coverage", "-O0"]
                if linux and mode in ("sanitizer", "thread"):
                    extra += ["-fno-pie", "-no-pie"]
                args = [*common, *extra, *files, *linker, "-o", str(exe)]
            run(args, kind + "-" + mode + "-build")
            log = run([str(exe)], kind + "-" + mode + "-run", (0, 1))
            rows = re.findall(r"^(PASS|FAIL|UNAVAILABLE) (QSA-\S+) (.*)$", log, re.M)
            record["results"].append({"kind": kind, "mode": mode,
                                      "tests": [{"id": i, "status": s.lower(), "description": d} for s, i, d in rows],
                                      "binary_sha256": hashlib.sha256(exe.read_bytes()).hexdigest()})
            if len(rows) != len(expected) or {i for _, i, _ in rows} != expected:
                raise RuntimeError("Incomplete or duplicate test register: " + kind + "-" + mode)
            if any(s == "FAIL" or (s == "UNAVAILABLE" and i not in OPTIONAL) for s, i, _ in rows):
                raise RuntimeError("Failed applicable test: " + kind + "-" + mode)
            if record["commands"][-1]["exit_code"] != 0 or "SUMMARY 0 failed" not in log:
                raise RuntimeError("Nonzero exit or inconsistent summary")
            if mode == "release":
                if msvc:
                    run(["dumpbin", "/DISASM", str(exe)], kind + "-disassembly")
                elif linux:
                    run(["objdump", "-d", "-w", str(exe)], kind + "-disassembly")
                else:
                    run(["otool", "-tvV", str(exe)], kind + "-disassembly")

        if profile == "core":
            for kind in TESTS:
                build(kind, "release")
                build(kind, "sanitizer")
        elif profile == "thread":
            for kind in TESTS:
                build(kind, "thread")
        elif profile == "static-coverage" and compiler == "gcc":
            for name in SOURCES[:8]:
                log = run([*common, "-fanalyzer", "-Wall", "-Wextra", "-c",
                           str(SRC / (name + ".c")), "-o", str(out / (name + "-static.o"))],
                          name + "-static-analysis")
                record.setdefault("static_warning_counts", {})[name] = len(re.findall(r"\bwarning:", log))
            for kind in TESTS:
                build(kind, "coverage")
                for name in SOURCES[:8]:
                    files = list(out.glob(f"{kind}-coverage*{name}.gcno"))
                    if len(files) != 1:
                        raise RuntimeError("Missing or ambiguous coverage file: " + kind + "/" + name)
                    run(["gcov-14", "-b", "-c", "-j", str(files[0])], kind + "-" + name + "-coverage")
        else:
            raise ValueError("Unknown profile")
        record["status"] = "executed_review_pending"
    except Exception as e:
        record["error"] = str(e)
        print("[INCOMPLETE]", e, flush=True)
    finally:
        record["artifacts"] = {p.relative_to(out).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in sorted(out.rglob("*")) if p.is_file()}
        (out / "results.json").write_text(json.dumps(record, indent=2) + "\n")
        (out / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out).as_posix()}\n"
                                               for p in sorted(out.rglob("*")) if p.is_file()))
        print(json.dumps({k: record[k] for k in ("compiler", "backend", "profile", "status", "results", "error")
                          if k in record}, indent=2), flush=True)
    return 0 if record["status"] == "executed_review_pending" else 1


if __name__ == "__main__":
    sys.exit(main())
