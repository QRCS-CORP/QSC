"""QSA-03B: one profile per CI job, retained evidence and strict acceptance."""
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
HERE = Path(__file__).resolve().parent
SRC = ROOT / "Source/QSC"
BASE = "9f152147ba5cec62b443753dad9df3e1886da880"
EXPECTED = {f"QSC-AES-FUNC-{i:03d}" for i in range(1, 15)} | {"QSC-AES-EXT-001", "QSC-AES-EXT-002"}
SOURCES = ["aes.c", "sha3.c", "intutils.c", "memutils.c", "sha2.c"]
X86 = ["-march=x86-64", "-mtune=generic"]
SCALAR = X86 + ["-mno-avx", "-mno-avx2", "-mno-avx512f", "-mno-aes", "-mno-pclmul"]
AESNI = X86 + ["-maes", "-mpclmul", "-mssse3", "-msse4.1", "-mno-avx"]
V256 = X86 + ["-maes", "-mpclmul", "-mssse3", "-msse4.1", "-mavx2", "-mbmi2", "-mvaes", "-mvpclmulqdq", "-mno-avx512f"]
V512 = X86 + ["-maes", "-mpclmul", "-mssse3", "-msse4.1", "-mavx2", "-mbmi2", "-mvaes", "-mvpclmulqdq", "-mavx512f", "-mavx512bw", "-mavx512dq", "-mavx512vl"]
BACKENDS = {
    "scalar": (SCALAR, [], "QSA_EXPECT_SCALAR"),
    "aesni": (AESNI, ["aes", "pclmulqdq", "ssse3", "sse4_1"], "QSA_EXPECT_AESNI"),
    "vaes256": (V256, ["aes", "pclmulqdq", "ssse3", "sse4_1", "avx2", "bmi2", "vaes", "vpclmulqdq"], "QSA_EXPECT_VAES256"),
    "vaes512": (V512, ["aes", "pclmulqdq", "ssse3", "sse4_1", "avx2", "bmi2", "vaes", "vpclmulqdq", "avx512f", "avx512bw", "avx512dq", "avx512vl"], "QSA_EXPECT_VAES512"),
    "arm": (["-march=armv8-a+crypto"], ["aes", "pmull", "sha2", "asimd"], "QSA_EXPECT_ARM_AES"),
}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    compiler, backend, destination = sys.argv[1:4]
    out = Path(destination).resolve()
    out.mkdir(parents=True, exist_ok=False)
    flags, required, guard = BACKENDS[backend]
    msvc = compiler == "msvc"
    cc = "cl" if msvc else {"gcc": "gcc-14", "clang": "clang-18"}[compiler]
    record = {"schema_version": "1.0", "component": "AES", "campaign": "QSA-03B",
              "source_commit": BASE, "assurance_commit": os.getenv("GITHUB_SHA"),
              "workflow_run_id": os.getenv("GITHUB_RUN_ID"),
              "workflow_run_attempt": os.getenv("GITHUB_RUN_ATTEMPT"),
              "timestamp": datetime.now(timezone.utc).isoformat(),
              "platform": platform.platform(), "architecture": platform.machine(),
              "compiler": compiler, "backend": backend, "status": "blocked",
              "commands": [], "variants": [], "pending_review": []}

    def run(argv, cwd, name, timeout=900, accept=(0,)):
        path = cwd / (name + ".log")
        item = {"argv": argv, "log": str(path.relative_to(out)), "exit_code": None}
        record["commands"].append(item)
        with path.open("wb") as stream:
            result = subprocess.run(argv, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT,
                                    check=False, timeout=timeout, env=os.environ.copy())
        item["exit_code"] = result.returncode
        if result.returncode not in accept:
            print(path.read_text(errors="replace")[-12000:], flush=True)
            raise RuntimeError(f"{name}: exit {result.returncode}")
        return path

    def build(cwd, variant, mode, harness, extra=None):
        macro = [guard] + (["QSC_HBA_HKDF_EXTENSION", "QSA_EXPECT_HKDF"] if variant == "hkdf" else [])
        selected_sources = [s for s in SOURCES if s != ("sha2.c" if variant == "kmac" else "sha3.c")]
        binary = cwd / (mode + (".exe" if msvc else ""))
        files = [str(HERE / harness)] + [str(SRC / s) for s in selected_sources]
        if msvc:
            args = [cc, "/nologo", "/std:c11", "/O2", "/DNDEBUG", "/D_CRT_SECURE_NO_WARNINGS",
                    "/I" + str(SRC), *["/D" + d for d in macro]]
            if mode == "sanitizer":
                args += ["/fsanitize=address", "/Zi"]
            args += files + ["/Fe:" + str(binary), "/link", "/INCREMENTAL:NO"]
        else:
            opts = ["-std=gnu11", "-O2", "-g", *flags, "-I" + str(SRC), *["-D" + d for d in macro]]
            if backend == "scalar":
                opts += ["-fno-tree-vectorize"] if compiler == "gcc" else ["-fno-vectorize", "-fno-slp-vectorize"]
            if mode == "sanitizer":
                opts += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                         "-fno-omit-frame-pointer", "-fno-pie", "-no-pie"]
            args = [cc, *opts, *(extra or []), *files, "-pthread", "-o", str(binary)]
        run(args, cwd, mode + "-build")
        return binary

    def functional(binary, cwd, mode):
        log = run([str(binary)], cwd, mode + "-run")
        content = log.read_text(errors="replace")
        matches = re.findall(r"^\[(PASS|FAIL)\] (\S+) (.+)$", content, re.M)
        if (len(matches) != len(EXPECTED) or {i for _, i, _ in matches} != EXPECTED
                or any(s != "PASS" for s, _, _ in matches) or "Summary: PASS" not in content
                or re.search(r"ERROR: (?:AddressSanitizer|LeakSanitizer)|runtime error:", content)):
            raise RuntimeError("Functional/sanitizer result register mismatch")
        return {"mode": mode, "status": "pass", "binary_sha256": digest(binary),
                "cases": [{"id": i, "name": n, "result": s.lower()} for s, i, n in matches]}

    try:
        run(["git", "-C", str(ROOT), "diff", "--exit-code", BASE, "HEAD", "--", "Source", "CMakeLists.txt"], out, "protected-source-check")
        record["source_sha256"] = {p.name: digest(p) for p in sorted(SRC.glob("*.h"))}
        record["source_sha256"].update({s: digest(SRC / s) for s in SOURCES})
        record["harness_sha256"] = {p.name: digest(p) for p in sorted(HERE.glob("*.c"))}
        record["runner_sha256"] = {p.name: digest(p) for p in sorted(HERE.glob("*.py"))}
        if msvc:
            if platform.system() != "Windows" or platform.machine().lower() not in ("amd64", "x86_64") or backend != "scalar":
                raise RuntimeError("Unsupported MSVC profile")
            run([cc, "/Bv"], out, "compiler-version", accept=(0, 2))
        else:
            if platform.system() != "Linux":
                raise RuntimeError("Linux profile required")
            if (backend == "arm") != (platform.machine() == "aarch64"):
                raise RuntimeError("Unexpected architecture")
            cpu = Path("/proc/cpuinfo").read_text()
            (out / "cpuinfo.log").write_text(cpu)
            feature_sets = [set(m.split()) for m in re.findall(r"^(?:flags|Features)\s*:\s*(.*)$", cpu, re.M)]
            if required and (not feature_sets or any(not set(required) <= s for s in feature_sets)):
                record["status"] = "unsupported_runner_cpu"
                raise RuntimeError("Runner does not expose all selected CPU features")
            run([cc, "--version"], out, "compiler-version")
            run(["objdump", "--version"], out, "objdump-version")
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1" if msvc else "detect_leaks=1:halt_on_error=1"
        os.environ["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        for variant in ("kmac", "hkdf"):
            cwd = out / variant
            cwd.mkdir()
            entry = {"variant": variant, "status": "incomplete", "tests": []}
            record["variants"].append(entry)
            run([sys.executable, str(HERE / "generate_extended.py"), variant], cwd, "reference")
            exe = build(cwd, variant, "release", "aes_extended.c")
            entry["tests"].append(functional(exe, cwd, "release"))
            disasm = run(["dumpbin", "/DISASM", str(exe)] if msvc else ["objdump", "-d", "-w", str(exe)], cwd, "release-disassembly")
            instructions = disasm.read_text(errors="replace").lower()
            if backend == "aesni" and not ("aesenc" in instructions and "pclmul" in instructions):
                raise RuntimeError("Expected AES-NI/PCLMUL instructions absent")
            if backend.startswith("vaes") and not ("vaesenc" in instructions and "vpclmul" in instructions
                    and ("%ymm" if backend == "vaes256" else "%zmm") in instructions):
                raise RuntimeError("Expected VAES/VPCLMUL instructions absent")
            if backend == "arm" and not ("aese" in instructions and "pmull" in instructions):
                raise RuntimeError("Expected ARM AES/PMULL instructions absent")
            entry["binary_review"] = "disassembly_retained_review_pending"
            exe = build(cwd, variant, "sanitizer", "aes_extended.c")
            entry["tests"].append(functional(exe, cwd, "sanitizer"))
            if compiler == "gcc" and backend == "scalar":
                exe = build(cwd, variant, "coverage", "aes_extended.c", ["--coverage"])
                entry["tests"].append(functional(exe, cwd, "coverage"))
                gcno = list(cwd.glob("*aes.gcno"))
                if len(gcno) != 1:
                    raise RuntimeError("AES coverage object missing or ambiguous")
                run(["gcov-14", "-b", "-c", str(gcno[0])], cwd, "coverage-report")
                macro = ["-DQSC_HBA_HKDF_EXTENSION"] if variant == "hkdf" else []
                static = run([cc, "-std=gnu11", "-O2", *flags, *macro, "-fanalyzer", "-Wall",
                              "-I" + str(SRC), "-c", str(SRC / "aes.c"), "-o", str(cwd / "static-aes.o")],
                             cwd, "static-analysis")
                entry["static_warning_count"] = len(re.findall(r"\bwarning:", static.read_text(errors="replace")))
                if entry["static_warning_count"]:
                    record["pending_review"].append(variant + " static diagnostics")
            if compiler == "clang" and backend == "scalar":
                fuzzer = build(cwd, variant, "fuzzer", "aes_fuzz.c",
                               ["-fsanitize=fuzzer,address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"])
                corpus = cwd / "corpus"
                corpus.mkdir()
                (corpus / "seed").write_bytes(bytes(range(128)))
                flog = run([str(fuzzer), str(corpus), "-seed=20261210", "-runs=100000",
                            "-max_len=4145", "-timeout=10", "-max_total_time=180"], cwd, "fuzz", timeout=300)
                if not re.search(r"Done \d+ runs", flog.read_text(errors="replace")):
                    raise RuntimeError("Fuzz completion marker missing")
                entry["fuzz"] = "completed_bounded_campaign"
            entry["status"] = "pass"
            print(f"[PASS] {compiler}-{backend}-{variant} functional and sanitizer qualification", flush=True)
        record["pending_review"].append("compiled-code semantic review")
        record["status"] = "executed_review_pending"
    except Exception as exc:
        record["error"] = str(exc)
        if record["status"] != "unsupported_runner_cpu":
            record["status"] = "failed_or_incomplete"
        print(f"[FAIL] {exc}", flush=True)
    finally:
        record["artifacts"] = {p.relative_to(out).as_posix(): digest(p) for p in sorted(out.rglob("*")) if p.is_file()}
        (out / "results.json").write_text(json.dumps(record, indent=2) + "\n")
        (out / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.relative_to(out).as_posix()}\n"
            for p in sorted(out.rglob("*")) if p.is_file() and p.name != "SHA256SUMS"))
        print(json.dumps({k: record[k] for k in ("component", "source_commit", "compiler", "backend", "status", "variants", "pending_review", "error") if k in record}, indent=2))
    return 0 if record["status"] == "executed_review_pending" else 1


if __name__ == "__main__":
    sys.exit(main())
