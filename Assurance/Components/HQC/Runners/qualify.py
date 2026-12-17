"""QSA-17B native HQC regression execution and evidence retention."""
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
TEST = ROOT / "Source/QSCTest"
BASE = "edaab8bed402a08d1c2716492545553abf59afb0"
FLAGS = {
    "scalar": ["-march=x86-64", "-mno-avx"],
    "avx2": ["-mavx2", "-mpclmul", "-mbmi2"],
    "avx512": ["-mavx2", "-mpclmul", "-mbmi2", "-mavx512f", "-mavx512bw", "-mavx512dq", "-mavx512vl"],
    "arm64": [],
}
FEATURES = {
    "scalar": [],
    "avx2": ["avx2", "pclmulqdq", "bmi2"],
    "avx512": ["avx2", "pclmulqdq", "bmi2", "avx512f", "avx512bw", "avx512dq", "avx512vl"],
    "arm64": ["asimd"],
}
EXPECTED = ["QSA-HQC-GENERIC-KAT-001","QSA-HQC-GENERIC-FUNC-001","QSA-HQC-1-FUNC-001","QSA-HQC-3-FUNC-001","QSA-HQC-5-FUNC-001","QSA-HQC-GENERIC-FUNC-002","QSA-HQC-GENERIC-FUNC-003","QSA-HQC-GENERIC-FUNC-004"]
CONFIGS = [
    ("HQC-1", None),
    ("HQC-3", "QSC_HQC_S3N4602"),
    ("HQC-5", "QSC_HQC_S5N7333"),
]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    compiler, backend, profile, destination = sys.argv[1:5]
    out = Path(destination).resolve()
    out.mkdir(parents=True, exist_ok=False)
    win = compiler == "msvc"
    linux = platform.system() == "Linux"
    cc = {"gcc": "gcc-14", "clang": "clang-18", "apple-clang": "clang", "msvc": "cl"}[compiler]
    harness = HERE / "Harness/functional.c"
    source = [SRC / (name + ".c") for name in
              ("hqc", "hqcbase", "hqcbase_avx2", "hqc1", "hqc3", "hqc5", "sha3", "intutils", "memutils", "csp", "aes")]
    source += [TEST / "hqc_test.c", TEST / "nistrng.c", TEST / "testutils.c"]
    record = dict(campaign="QSA-17B", source_commit=BASE, assurance_commit=os.getenv("GITHUB_SHA"),
                  compiler=compiler, host_profile=backend, hqc_backend="avx2-pclmul" if backend in ("avx2", "avx512") else "reference",
                  build_profile=profile, platform=platform.platform(), architecture=platform.machine(),
                  fixture_provenance="QSC-local regression; not official upstream KAT", status="incomplete", commands=[], results=[])

    def run(args, name, cwd=out, accepted=(0,), timeout=900):
        argv = [str(x) for x in args]
        log = out / (name + ".log")
        entry = dict(argv=argv, log=log.name)
        record["commands"].append(entry)
        with log.open("wb") as stream:
            proc = subprocess.run(argv, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT, timeout=timeout)
        entry["exit_code"] = proc.returncode
        data = log.read_text(errors="replace")
        if proc.returncode not in accepted:
            print(data[-12000:], flush=True)
            raise RuntimeError(name + " failed")
        return data

    try:
        run(["git", "-C", ROOT, "diff", "--exit-code", BASE, "HEAD", "--", "Source", "CMakeLists.txt", "cmake"], "protected-source")
        record["source_sha256"] = {str(p.relative_to(ROOT)): sha(p) for p in
                                   [harness, Path(__file__), *source, *sorted(SRC.glob("hqc*.h")), SRC / "hqcprivatesample.inc",
                                    SRC / "qsccommon.h", TEST / "hqc_test.h"]}
        if backend == "arm64" and platform.machine().lower() not in ("arm64", "aarch64"):
            raise RuntimeError("Requested native ARM64 host unavailable")
        if backend != "arm64" and platform.machine().lower() not in ("x86_64", "amd64"):
            raise RuntimeError("Requested native x86-64 host unavailable")
        if linux:
            cpu = Path("/proc/cpuinfo").read_text()
            (out / "cpuinfo.log").write_text(cpu)
            cores = [set(x.split()) for x in re.findall(r"^(?:flags|Features)\s*:\s*(.*)$", cpu, re.M)]
            needed = set(FEATURES[backend])
            if needed and (not cores or any(not needed <= c for c in cores)):
                raise RuntimeError("Requested native CPU features unavailable")
        elif win:
            run(["systeminfo"], "host-inventory")
        else:
            run(["sysctl", "hw.machine", "hw.optional.neon"], "host-inventory")
        run([cc, "/Bv"] if win else [cc, "--version"], "compiler-version", accepted=(0, 2) if win else (0,))
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1:detect_leaks=1" if linux else "halt_on_error=1"
        os.environ["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        if win:
            flags = [cc, "/nologo", "/std:c11", "/O2", "/DNDEBUG", "/D_CRT_SECURE_NO_WARNINGS", "/Gy",
                     "/I" + str(SRC), "/I" + str(TEST)]
            if backend == "avx2":
                flags += ["/arch:AVX2"]
            if profile == "sanitizer":
                flags += ["/fsanitize=address", "/Zi"]
            linker = ["/link", "/INCREMENTAL:NO", "/OPT:REF", "/STACK:8388608", "Bcrypt.lib", "Advapi32.lib"]
        else:
            flags = [cc, "-std=gnu11", "-O2", "-g", "-DNDEBUG", "-ffunction-sections", "-fdata-sections",
                     "-I" + str(SRC), "-I" + str(TEST), *FLAGS[backend]]
            linker = ["-pthread", "-lm", "-Wl,--gc-sections", "-ldl"] if linux else ["-pthread", "-lm", "-Wl,-dead_strip"]
            if profile == "sanitizer":
                flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
                if linux:
                    flags += ["-fno-pie", "-no-pie"]
        if profile == "sanitizer":
            record["instrumentation"] = ["AddressSanitizer"] if win else ["AddressSanitizer", "UndefinedBehaviorSanitizer"]
        else:
            record["instrumentation"] = []

        def qualify(label, selector):
            work = out / label
            work.mkdir()
            defs = ["QSA_EXPECT_" + backend.upper()]
            if selector:
                defs.append(selector)
            mode = "/D" if win else "-D"
            exe = work / ("qualify.exe" if win else "qualify")
            args = [*flags, *[mode + x for x in defs], harness, *source]
            args += ["/Fe:" + str(exe), *linker] if win else [*linker, "-o", exe]
            entry = dict(configuration=label, status="incomplete")
            record["results"].append(entry)
            try:
                run(args, label + "-build", work)
                entry["binary_sha256"] = sha(exe)
                result = run([exe], label + "-run", work)
                print(result, flush=True)
                observed = re.findall(r"^PASS (QSA-HQC-[A-Z0-9-]+) ", result, re.M)
                if (len(observed) != len(EXPECTED) or set(observed) != set(EXPECTED)
                        or "SUMMARY 0 failed" not in result or f"| {label} |" not in result):
                    raise RuntimeError("Missing or failing named test group or incorrect parameter selector")
                entry["tests"] = observed
                entry["status"] = "pass"
            except Exception as error:
                entry["status"] = "fail"
                entry["error"] = str(error)
                print(str(error), flush=True)

        qualify(*CONFIGS[0])
        qualify(*CONFIGS[1])
        qualify(*CONFIGS[2])
        if any(r["status"] != "pass" for r in record["results"]):
            raise RuntimeError("One or more parameter configurations failed")
        record["status"] = "executed_review_pending"
    except Exception as error:
        record["error"] = str(error)
        raise
    finally:
        (out / "results.json").write_text(json.dumps(record, indent=2) + "\n")
        (out / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.relative_to(out).as_posix()}\n" for p in sorted(out.rglob("*")) if p.is_file() and p.name != "SHA256SUMS"))


if __name__ == "__main__":
    main()
