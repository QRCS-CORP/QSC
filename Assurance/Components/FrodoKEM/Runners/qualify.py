"""QSA-07B native functional conformance with primary evidence retention."""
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
BASE = "0b0971465700d73aa1bc27854e97826b07871cbf"
FLAGS = {
    "scalar": ["-march=x86-64", "-mno-avx"],
    "avx2": ["-mavx2", "-mbmi2"],
    "avx512": ["-mavx2", "-mbmi2", "-mavx512f", "-mavx512bw", "-mavx512dq", "-mavx512vl"],
    "neon": [],
}
FEATURES = {
    "scalar": [],
    "avx2": ["avx2", "bmi2"],
    "avx512": ["avx2", "bmi2", "avx512f", "avx512bw", "avx512dq", "avx512vl"],
    "neon": [],
}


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
              ("frodo", "frodobase_avx2", "frodobase_avx512", "frodobase_neon", "sha3", "intutils", "memutils", "aes")]
    source += [TEST / "nistrng.c", TEST / "testutils.c"]
    count = 100 if profile == "release" else 10
    record = dict(campaign="QSA-07B", source_commit=BASE, assurance_commit=os.getenv("GITHUB_SHA"),
                  compiler=compiler, backend=backend, profile=profile, platform=platform.platform(),
                  architecture=platform.machine(), vectors_per_parameter=count, status="incomplete", commands=[], results=[])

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
                                   [harness, Path(__file__), *source, TEST / "frodo_test.c", *sorted(SRC.glob("frodo*.h"))]}
        # Retain the original, source-pinned KAT definitions and helpers only.
        # Do not depend on link-time removal of unrelated QSCTest entry points.
        fixture_text = (TEST / "frodo_test.c").read_text(encoding="utf-8")
        boundary = r"/*! \brief Verify a modified ciphertext produces exactly SHAKE(ct || s)."
        if fixture_text.count(boundary) != 1:
            raise RuntimeError("Pinned KAT source boundary not found uniquely")
        fixture_prefix = fixture_text.split(boundary, 1)[0]
        if "static bool frodo_test_kat(" not in fixture_prefix or "static bool frodo_test_concurrent(" in fixture_prefix:
            raise RuntimeError("Unexpected KAT source slice")
        kat_include = out / "frodo_kat.inc"
        kat_include.write_text(fixture_prefix, encoding="utf-8")
        record["kat_include_sha256"] = sha(kat_include)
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
            run(["sysctl", "-a"], "host-inventory")
        run([cc, "/Bv"] if win else [cc, "--version"], "compiler-version", accepted=(0, 2) if win else (0,))
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1:detect_leaks=1" if linux else "halt_on_error=1"
        os.environ["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        if win:
            flags = [cc, "/nologo", "/std:c11", "/O2", "/DNDEBUG", "/D_CRT_SECURE_NO_WARNINGS", "/Gy",
                     "/I" + str(SRC), "/I" + str(TEST), "/I" + str(out)]
            if backend == "avx2":
                flags += ["/arch:AVX2"]
            if profile == "sanitizer":
                flags += ["/fsanitize=address", "/Zi"]
            linker = ["/link", "/INCREMENTAL:NO", "/OPT:REF", "Bcrypt.lib", "Advapi32.lib"]
        else:
            flags = [cc, "-std=gnu11", "-O2", "-g", "-DNDEBUG", "-ffunction-sections", "-fdata-sections",
                     "-I" + str(SRC), "-I" + str(TEST), "-I" + str(out), *FLAGS[backend]]
            linker = ["-pthread", "-lm", "-Wl,--gc-sections", "-ldl"] if linux else ["-pthread", "-lm", "-Wl,-dead_strip"]
            if profile == "sanitizer":
                flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
                if linux:
                    flags += ["-fno-pie", "-no-pie"]

        def qualify(label, selector, generic_only):
            work = out / label
            work.mkdir()
            defs = ["QSA_EXPECT_" + backend.upper(), "QSA_KAT_COUNT=" + str(count), selector]
            if generic_only:
                defs += ["QSA_GENERIC_ONLY"]
            mode = "/D" if win else "-D"
            exe = work / ("qualify.exe" if win else "qualify")
            args = [*flags, *[mode + x for x in defs], harness, *source]
            args += ["/Fe:" + str(exe), *linker] if win else [*linker, "-o", exe]
            run(args, label + "-build", work)
            result = run([exe], label + "-run", work)
            print(result, flush=True)
            expected = {"QSA-FRODO-GENERIC-KAT-001"}
            if not generic_only:
                expected |= {"QSA-FRODO-640-KAT-001", "QSA-FRODO-976-KAT-001", "QSA-FRODO-1344-KAT-001"}
            observed = re.findall(r"^PASS (QSA-FRODO-[A-Z0-9-]+) cpu_seconds=(\S+)", result, re.M)
            if len(observed) != len(expected) or set(x for x, _ in observed) != expected or "SUMMARY 0 failed" not in result:
                raise RuntimeError("Missing or failing named test group")
            record["results"].append(dict(configuration=label, binary_sha256=sha(exe), tests=observed))

        qualify("qualified-and-generic-1344", "QSC_FRODO_S5N1344", False)
        qualify("generic-640", "QSC_FRODO_S1N640", True)
        qualify("generic-976", "QSC_FRODO_S3N976", True)
        record["status"] = "executed_review_pending"
    except Exception as error:
        record["error"] = str(error)
        raise
    finally:
        (out / "results.json").write_text(json.dumps(record, indent=2) + "\n")
        (out / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.relative_to(out).as_posix()}\n" for p in sorted(out.rglob("*")) if p.is_file() and p.name != "SHA256SUMS"))


if __name__ == "__main__":
    main()
