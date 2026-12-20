"""Reproducible QSC Keccak functional qualification for named compiler/CPU profiles.

/* 2020-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

The historical reference generators and qualification harnesses are retained
unmodified. A hash-verified temporary copy changes only the explicit scalar
configuration gate, human-readable profile/parallel labels and, for MSVC
SHA3 only, two read-only fixture opens. No production translation unit is changed.
"""

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import traceback

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "profile.json"
REPRO = Path("Assurance/Components/Keccak/Results/Primary/QSA-01E/reproduction")
SOURCES = ("sha3.c", "intutils.c", "memutils.c")
GUARD = re.compile(
    r"^#if defined\(QSC_SYSTEM_AVX_INTRINSICS\) \|\| defined\(QSC_SYSTEM_ARM_INTRINSICS\) "
    r"\|\| defined\(QSC_SYSTEM_AESNI_ENABLED\) \|\| defined\(QSC_KECCAK_UNROLLED_PERMUTATION\)\n"
    r"#\s*error Unexpected (?:configuration for the compact scalar baseline|scalar configuration)\n#endif",
    re.M,
)
TEST_LINE = re.compile(r"^\[(PASS|FAIL)\] (QSC-[A-Z0-9]+-FUNC-\d+)\s+(.*)$", re.M)
FEATURES = {
    "AVX": ("QSC_SYSTEM_HAS_AVX",),
    "AVX2": ("QSC_SYSTEM_HAS_AVX2",),
    "AVX512": ("QSC_SYSTEM_HAS_AVX2", "QSC_SYSTEM_HAS_AVX512"),
    "NEON": ("QSC_SYSTEM_HAS_ARM_NEON", "QSC_SYSTEM_ARM_INTRINSICS"),
    "ARM-SHA3": ("QSC_SYSTEM_HAS_ARM_NEON", "QSC_SYSTEM_ARM_INTRINSICS", "QSC_SYSTEM_ARM_SHA3_ENABLED"),
    "UNROLLED": ("QSC_KECCAK_UNROLLED_PERMUTATION",),
    "ARM-PORTABLE": ("QSC_SYSTEM_ARM_INTRINSICS_DISABLED",),
    "BASELINE": (),
}
ALL_FEATURES = (
    "QSC_SYSTEM_HAS_AVX", "QSC_SYSTEM_HAS_AVX2", "QSC_SYSTEM_HAS_AVX512",
    "QSC_SYSTEM_HAS_ARM_NEON", "QSC_SYSTEM_ARM_INTRINSICS",
    "QSC_SYSTEM_ARM_SHA3_ENABLED", "QSC_KECCAK_UNROLLED_PERMUTATION",
    "__AVX512VL__", "QSC_SYSTEM_ARM_INTRINSICS_DISABLED",
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def check_sha(path, expected):
    actual = sha(path)
    if actual != expected:
        raise ValueError(f"Identity mismatch: {path}: expected {expected}, got {actual}")
    return actual


def arch_name():
    value = platform.machine().lower()
    if value in ("amd64", "x86_64"):
        return "x86_64"
    if value in ("arm64", "aarch64"):
        return "aarch64"
    return value


def run(command, cwd, logfile, time_limit, env=None):
    """Capture the complete command result without invoking a shell."""
    command = [str(x) for x in command]
    logfile.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ) if env is None else env
    try:
        with logfile.open("wb") as stream:
            process = subprocess.run(command, cwd=cwd, stdout=stream,
                                     stderr=subprocess.STDOUT, timeout=time_limit, env=env, check=False)
        return {"argv": command, "exit_code": process.returncode, "timeout": False}
    except subprocess.TimeoutExpired:
        return {"argv": command, "exit_code": None, "timeout": True}
    except OSError as exc:
        with logfile.open("ab") as stream:
            stream.write((f"Launch failed: {exc}\n").encode("utf-8"))
        return {"argv": command, "exit_code": None, "timeout": False, "launch_error": str(exc)}


def command_text(command, cwd):
    return subprocess.check_output([str(x) for x in command], cwd=cwd, stderr=subprocess.STDOUT,
                                   timeout=20, text=True).strip()


def capture_cpu(profile, out):
    """Confirm OS-visible CPU capability before any native executable is run."""
    required = set(profile["cpu_features"])
    architecture = arch_name()
    host_os = platform.system()
    result = {"os": host_os, "architecture": architecture, "required": sorted(required),
              "cpu_check": "not_run", "observed": [], "missing": []}
    if architecture != profile["architecture"] or host_os != profile["os"]:
        result.update(cpu_check="unavailable", reason="Architecture or operating system does not match requested profile")
        return result
    if host_os == "Linux":
        data = Path("/proc/cpuinfo").read_text(encoding="utf-8")
        (out / "cpuinfo.txt").write_text(data, encoding="utf-8")
        sets = [set(x.split()) for x in re.findall(r"^(?:flags|Features)\s*:\s*(.*)$", data, re.M)]
        observed = set.intersection(*sets) if sets else set()
    elif host_os == "Windows":
        # .NET hardware-intrinsics IsSupported includes operating-system support.
        names = {"avx": "Avx", "avx2": "Avx2", "aes": "Aes", "pclmulqdq": "Pclmulqdq",
                 "bmi2": "Bmi2", "avx512f": "Avx512F", "avx512bw": "Avx512BW",
                 "avx512dq": "Avx512DQ", "avx512vl": "Avx512F+VL"}
        observed = set()
        if required:
            query = "; ".join(
                f"$t = 'System.Runtime.Intrinsics.X86.{names[x]}, System.Private.CoreLib' -as [type]; "
                f"if ($null -ne $t -and $t::IsSupported) {{ '{x}' }}" for x in sorted(required))
            status = run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", query],
                         out, out / "cpu-preflight.log", 30)
            if status["exit_code"] != 0:
                result.update(cpu_check="unavailable", reason="Could not independently verify OS/CPU features")
                return result
            observed = set((out / "cpu-preflight.log").read_text(encoding="utf-8", errors="replace").split())
    else:
        observed = set()
    result["observed"] = sorted(observed)
    result["missing"] = sorted(required - observed)
    result["cpu_check"] = "available" if not result["missing"] else "unavailable"
    return result


def adapt_harness(original, target, backend, compiler):
    """Derive a hash-checked harness with profile labels and MSVC fixture-open compatibility."""
    text = original.read_bytes().decode("utf-8")
    required = set(FEATURES[backend])
    if backend in ("AVX2", "AVX512"):
        required.add("QSC_SYSTEM_HAS_AVX")
    if backend == "AVX512" and compiler != "msvc":
        required.add("__AVX512VL__")
    forbidden = (set(ALL_FEATURES[:7]) | {"QSC_SYSTEM_ARM_INTRINSICS_DISABLED"}) - required
    clauses = [f"!defined({x})" for x in sorted(required)]
    clauses += [f"defined({x})" for x in sorted(forbidden)]
    guard = "#if " + " || ".join(clauses) + "\n#\terror Unexpected supplemental Keccak backend\n#endif"
    for macro in ALL_FEATURES:
        guard += (f'\n#if defined({macro})\n#\tpragma message("KECCAK_FEATURE {macro}=1")'
                  f'\n#else\n#\tpragma message("KECCAK_FEATURE {macro}=0")\n#endif')
    text, count = GUARD.subn(lambda _: guard, text)
    if count != 1:
        raise ValueError(f"Expected exactly one historical scalar gate in {original}")
    # Historical stable IDs and execution statements are retained.
    text = text.replace("scalar qualification", f"{backend} supplemental qualification")
    text = text.replace("scalar fallback", "parallel equivalence")
    # MSVC /sdl treats the legacy fopen declaration as C4996. Preserve the
    # independent fixture and every test statement outside these two opens.
    crt_open_substitutions = 0
    if compiler == "msvc" and target.name == "sha3.c":
        for filename in ('"permutation.bin"', 'filename'):
            old_open = f'\tfp = fopen({filename}, "rb");\n\tres = (fp != NULL);'
            new_open = (f'\tfp = NULL;\n'
                        f'\tres = (fopen_s(&fp, {filename}, "rb") == 0 && fp != NULL);')
            if text.count(old_open) != 1:
                raise ValueError(f"Expected exactly one historical fixture open for {filename}")
            text = text.replace(old_open, new_open, 1)
            crt_open_substitutions += 1
    target.write_bytes(text.encode("utf-8"))
    return {"original_sha256": sha(original), "derived_sha256": sha(target),
            "gate_substitutions": count, "crt_open_substitutions": crt_open_substitutions,
            "required_macros": sorted(required), "forbidden_macros": sorted(forbidden)}


def compiler_flags(profile, mode):
    if profile["compiler"] == "msvc":
        flags = ["/nologo", "/TC", "/std:c17", "/W3", "/sdl", "/O2"] + profile["isa_flags"]
        if mode == "asan":
            flags += ["/fsanitize=address", "/Zi"]
        return flags
    flags = ["-std=c17", "-pthread"] + profile["isa_flags"]
    if mode == "coverage":
        return flags + ["-O0", "-g", "--coverage"]
    flags += ["-O2", "-g", "-ffunction-sections", "-fdata-sections"]
    if mode == "asan-ubsan":
        flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
                  "-fno-pie"]
    return flags


def compile_obj(compiler, profile, flags, include, source, obj, logfile, seconds):
    if profile["compiler"] == "msvc":
        command = [compiler, *flags, "/I" + str(include), "/c", source, "/Fo" + str(obj)]
    else:
        command = [compiler, *flags, "-I", include, "-c", source, "-o", obj]
    return run(command, obj.parent, logfile, seconds)


def link_exe(compiler, profile, mode, objects, exe, logfile, seconds):
    if profile["compiler"] == "msvc":
        flags = ["/nologo"]
        if mode == "asan":
            flags.append("/fsanitize=address")
        linkflags = ["/INCREMENTAL:NO"]
        if mode == "release" and profile.get("msbuild_configuration"):
            flags.append("/MT")
            linkflags += ["/LTCG", "/MAP:" + str(exe.with_suffix(".map"))]
        command = [compiler, *flags, *objects, "/Fe" + str(exe), "/link", *linkflags]
    else:
        flags = ["-pthread"]
        if mode == "asan-ubsan":
            flags += ["-fsanitize=address,undefined", "-no-pie"]
        if mode == "coverage":
            flags += ["--coverage"]
        command = [compiler, *objects, *flags, "-o", exe]
    return run(command, exe.parent, logfile, seconds)


def inspect_symbols(profile, obj, out):
    command = ["dumpbin", "/symbols", obj] if profile["compiler"] == "msvc" else ["nm", obj]
    status = run(command, out, out / "sha3-symbols.log", 30)
    text = (out / "sha3-symbols.log").read_text(encoding="utf-8", errors="replace")
    expected = {"AVX2": ["qsc_keccakx4_absorb", "qsc_keccakx4_squeezeblocks"],
                "AVX512": ["qsc_keccakx4_absorb", "qsc_keccakx4_squeezeblocks",
                           "qsc_keccakx8_absorb", "qsc_keccakx8_squeezeblocks"]}.get(profile["backend"], [])
    found = {x: bool(re.search(r"\b" + re.escape(x) + r"\b", text)) for x in expected}
    result = {"command": status, "native_symbol_checks": found,
              "status": "pass" if status["exit_code"] == 0 and all(found.values()) else "incomplete"}
    if profile["backend"] == "ARM-SHA3":
        disassembly = out / "sha3-disassembly.log"
        ins = run(["objdump", "-d", obj], out, disassembly, 60)
        code = disassembly.read_text(encoding="utf-8", errors="replace")
        instructions = {name: bool(re.search(r"\b" + name + r"\s", code, re.I))
                        for name in ("eor3", "bcax", "rax1")}
        result["arm_sha3_instruction_check"] = {"command": ins, "observed": instructions}
        if ins["exit_code"] != 0 or not all(instructions.values()):
            result["status"] = "incomplete"
    return result



def build_msbuild(profile, repo, out, limits):
    """Build the selected x64 project and preserve the exact linked library and compiler evidence."""
    result = {"status": "incomplete", "configuration": profile["msbuild_configuration"],
              "scope": "actual MSBuild release library linked to each independently derived harness",
              "expected_architecture_option": profile["isa_flags"][0]}
    msbuild = shutil.which("msbuild.exe") or shutil.which("msbuild")
    if not msbuild:
        raise ValueError("MSBuild executable unavailable")
    result["msbuild_path"] = msbuild
    result["msbuild_version"] = command_text([msbuild, "-version", "-nologo"], repo)
    with tempfile.TemporaryDirectory(prefix="qsc-keccak-msbuild-") as temp:
        temp = Path(temp)
        objects = temp / "obj"
        output = temp / "out"
        objects.mkdir()
        output.mkdir()
        project = repo / "Source/QSC/QSC.vcxproj"
        build = [msbuild, str(project), "/nologo", "/t:Build",
                 "/p:Configuration=" + profile["msbuild_configuration"], "/p:Platform=x64",
                 "/p:IntDir=" + str(objects) + os.sep, "/p:OutDir=" + str(output) + os.sep,
                 "/m:1", "/v:diagnostic"]
        log = out / "msbuild.log"
        result["build"] = run(build, repo, log, limits["msbuild"])
        text = log.read_text(encoding="utf-8", errors="replace")
        # Preserve all direct compiler command lines containing sha3.c; do not
        # infer an ISA setting solely from a project label or property value.
        invoices = [line.strip() for line in text.splitlines()
                    if re.search(r"\bCL\.exe[\"\s]+/c\b", line, re.I)
                    and re.search(r"\bsha3\.c\b", line, re.I)]
        # GitHub diagnostic text can contain the command in more than one log record.
        invoices = list(dict.fromkeys(invoices))
        evidence = out / "msbuild-sha3-compiler-commands.json"
        write_json(evidence, invoices)
        result["sha3_compiler_command_count"] = len(invoices)
        result["actual_architecture_options"] = [
            re.findall(r"(?:^|\s)/arch:([A-Za-z0-9.]+)(?=\s|$)", line, re.I)
            for line in invoices]
        arch = profile["isa_flags"][0].split(":", 1)[1].upper()
        flags_ok = bool(invoices) and all([v.upper() for v in switches] == [arch]
                                          for switches in result["actual_architecture_options"])
        result["sha3_architecture_verified"] = flags_ok
        result["sha3_static_runtime_verified"] = bool(invoices) and all(
            re.search(r"(?:^|\s)/MT(?=\s|$)", line, re.I) for line in invoices)
        libs = list(output.glob("*.lib"))
        source_objects = list(objects.rglob("sha3.obj"))
        if (result["build"]["exit_code"] != 0 or not flags_ok or
                not result["sha3_static_runtime_verified"] or len(libs) != 1 or len(source_objects) != 1):
            result["library_candidates"] = [x.name for x in libs]
            result["sha3_object_count"] = len(source_objects)
            return result
        library = out / "QSC.lib"
        shutil.copyfile(libs[0], library)
        shutil.copyfile(source_objects[0], out / "sha3-msbuild.obj")
        result["library_sha256"] = sha(library)
        result["sha3_object_sha256"] = sha(out / "sha3-msbuild.obj")
        # Whole-program optimization objects need not expose normal COFF symbols.
        # The static-library linker member table, however, identifies native exports.
        symbols = out / "msbuild-library-symbols.log"
        result["library_symbol_command"] = run(["dumpbin", "/linkermember:1", library], out, symbols, 60)
        symbol_text = symbols.read_text(encoding="utf-8", errors="replace")
        native = ["qsc_keccakx4_absorb", "qsc_keccakx4_squeezeblocks",
                  "qsc_keccakx8_absorb", "qsc_keccakx8_squeezeblocks"]
        expected = {"AVX": [], "AVX2": native[:2], "AVX512": native}[profile["backend"]]
        observed = {s: bool(re.search(r"\b" + re.escape(s) + r"\b", symbol_text)) for s in native}
        result["native_symbol_checks"] = observed
        result["expected_native_symbols"] = expected
        result["status"] = ("pass" if result["library_symbol_command"]["exit_code"] == 0
                            and all(observed[s] == (s in expected) for s in native) else "incomplete")
    return result


def summarize_coverage(mode_dir, profile, obj, record):
    exe = "gcov-14"
    command = [exe, "-j", "-b", "-c", str(obj.with_suffix(".gcno"))]
    result = run(command, mode_dir, mode_dir / "gcov.log", 60)
    files = list(mode_dir.glob("*.gcov.json.gz"))
    if result["exit_code"] != 0 or len(files) != 1:
        return {"status": "incomplete", "command": result}
    report = json.loads(gzip.decompress(files[0].read_bytes()))
    source = next(x for x in report["files"] if x["file"].replace("\\", "/").endswith("/sha3.c"))
    lines = source["lines"]
    branches = [b for line in lines for b in line.get("branches", [])]
    funcs = source["functions"]
    return {"status": "measured", "command": result, "gcov_version": report["gcc_version"],
            "raw_file": files[0].name, "raw_sha256": sha(files[0]),
            "functions": [sum(x["execution_count"] > 0 for x in funcs), len(funcs)],
            "lines": [sum(x["count"] > 0 for x in lines), len(lines)],
            "branches": [sum(x["count"] > 0 for x in branches), len(branches)],
            "scope": "Union of four component executions in this profile's single instrumented sha3.c object"}


def integration(profile, repo, compiler, out, limits):
    """Full CMake release build and registered smoke test; never infer this from isolated tests."""
    result = {"status": "incomplete", "configuration": profile["integration_cpu_target"]}
    integration_dir = out / "integration"
    integration_dir.mkdir()
    with tempfile.TemporaryDirectory(prefix="qsc-keccak-integration-") as temp:
        build = Path(temp) / "build"
        config = ["cmake", "-S", repo, "-B", build, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                  "-DQSC_PROFILE=FULL", "-DQSC_CPU_TARGET=" + profile["integration_cpu_target"],
                  "-DQSC_ENABLE_TESTS=ON", "-DQSC_ENABLE_QSCTEST=ON", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
                  "-DCMAKE_C_COMPILER=" + str(compiler)]
        if profile["architecture"] == "aarch64" or profile["backend"] == "UNROLLED":
            config.append("-DCMAKE_C_FLAGS=" + " ".join(profile["isa_flags"]))
        result["configure"] = run(config, repo, integration_dir / "configure.log", limits["integration_configure"])
        if result["configure"]["exit_code"] == 0:
            result["build"] = run(["cmake", "--build", build, "--parallel", "2"], repo,
                                  integration_dir / "build.log", limits["integration_build"])
            if result["build"]["exit_code"] == 0:
                result["smoke"] = run(["ctest", "--test-dir", build, "--output-on-failure", "--no-tests=error"],
                                      repo, integration_dir / "smoke.log", limits["integration_smoke"])
        cc = build / "compile_commands.json"
        if cc.exists():
            entries = json.loads(cc.read_text(encoding="utf-8"))
            selected = [e for e in entries if Path(e["file"]).name in SOURCES]
            write_json(integration_dir / "compile-commands-keccak.json", selected)
            result["compile_command_records"] = len(selected)
            result["compile_commands_sha256"] = sha(integration_dir / "compile-commands-keccak.json")
            if profile["backend"] in ("ARM-SHA3", "ARM-PORTABLE", "UNROLLED"):
                sha3_entries = [entry for entry in selected if Path(entry["file"]).name == "sha3.c"]
                result["effective_profile_flags_verified"] = bool(sha3_entries) and all(
                    all(flag in entry.get("command", " ".join(entry.get("arguments", [])))
                        for flag in profile["isa_flags"]) for entry in sha3_entries)
    if (result.get("smoke", {}).get("exit_code") == 0 and result.get("compile_command_records", 0) >= 3
            and result.get("effective_profile_flags_verified", True)):
        result["status"] = "pass"
    return result


def finish(out, result):
    """Retain result plus hashes of every output member, including failed attempts."""
    write_json(out / "results.json", result)
    entries = [f"{sha(p)}  {p.relative_to(out).as_posix()}"
               for p in sorted(out.rglob("*")) if p.is_file() and p.name != "SHA256SUMS"]
    (out / "SHA256SUMS").write_text("\n".join(entries) + "\n", encoding="utf-8")
    summary = (f"Keccak supplemental profile {result['profile']}: {result['status']}\n"
               f"Named groups passed: {result.get('named_groups_passed', 0)} / "
               f"{result.get('named_groups_expected', 0)}\n")
    print(summary, flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write("## " + summary + "\n")
    return 0 if result["status"] == "pass" else 3 if result["status"] == "not_run_cpu_unavailable" else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--manifest", type=Path, default=MANIFEST, help="Explicit qualification manifest")
    ap.add_argument("--repo", type=Path, default=HERE.parents[2])
    ap.add_argument("--reproduction", type=Path, help="Explicit recovered local archive; local_snapshot only")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--local-snapshot", action="store_true", help="Verify file hashes, not a full Git checkout")
    ap.add_argument("--integrate", action="store_true", help="Run full build/smoke for applicable profiles")
    args = ap.parse_args()
    manifest_path = args.manifest.resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    profile = manifest["profiles"][args.profile]
    limits = manifest["timeout_seconds"]
    repo = args.repo.resolve()
    repro = (args.reproduction or repo / REPRO).resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    result = {"schema_version": "1.0", "campaign": manifest["campaign"], "profile": args.profile,
              "configuration": profile, "release_baseline_commit": manifest["release_baseline_commit"],
              "profile_manifest_sha256": sha(manifest_path), "runner_sha256": sha(Path(__file__)),
              "execution_scope": "local materialized snapshot" if args.local_snapshot else "Git checkout",
              "started_utc": datetime.now(timezone.utc).isoformat(), "status": "incomplete",
              "python": sys.version, "steps": [], "builds": [],
              "named_groups_expected": sum(len(x["expected_group_ids"]) for x in manifest["components"].values()) * len(profile["modes"]),
              "named_groups_passed": 0}
    try:
        if not args.local_snapshot:
            if args.reproduction:
                raise ValueError("Custom reproduction path is allowed only for a local snapshot")
            result["checkout_commit"] = command_text(["git", "rev-parse", "HEAD"], repo)
            source_tree = command_text(["git", "rev-parse", "HEAD:Source"], repo)
            if source_tree != manifest["source_tree_sha"]:
                raise ValueError(f"Source tree changed from qualified baseline: {source_tree}")
            result["checkout_source_tree"] = source_tree
        result["verified_source_sha256"] = {p: check_sha(repo / p, h) for p, h in manifest["source_identity"].items()}
        result["cpu_preflight"] = capture_cpu(profile, out)
        if result["cpu_preflight"]["cpu_check"] != "available":
            result["status"] = "not_run_cpu_unavailable"
            return finish(out, result)
        compiler = shutil.which(profile["compiler_command"])
        if not compiler:
            raise ValueError(f"Requested compiler not available: {profile['compiler_command']}")
        result["compiler_path"] = compiler
        ver = run([compiler, "/Bv"] if profile["compiler"] == "msvc" else [compiler, "--version"],
                  out, out / "compiler-version.log", 30)
        result["compiler_version_step"] = ver
        version_text = (out / "compiler-version.log").read_text(encoding="utf-8", errors="replace")
        if profile["compiler"] == "gcc":
            major = int(command_text([compiler, "-dumpversion"], out).split(".")[0])
        elif profile["compiler"] == "clang":
            major = int(re.search(r"clang version (\d+)", version_text).group(1))
        else:
            major = int(re.search(r"Version (\d+)\.", version_text, re.I).group(1))
        if major != profile["required_version_major"]:
            raise ValueError(f"Compiler major {major} does not match expected {profile['required_version_major']}")
        result["compiler_major"] = major

        # Regenerate exact known-answer fixture files once per profile.
        fixtures = out / "fixtures"
        fixtures.mkdir()
        adapted = out / "derived-harnesses"
        adapted.mkdir()
        result["references"] = {}
        result["harness_derivations"] = {}
        for name, info in manifest["components"].items():
            original = repro / info["harness"]
            reference = repro / info["reference"]
            check_sha(original, info["harness_sha256"])
            check_sha(reference, info["reference_sha256"])
            shared = reference.parents[2] / "SHA3/References/generate.py"
            check_sha(shared, info["shared_reference_sha256"])
            fx_dir = fixtures / name
            fx_dir.mkdir()
            step = run([sys.executable, "-B", reference], fx_dir, fx_dir / "reference.log", limits["reference"])
            if step["exit_code"] != 0:
                raise ValueError(f"Reference generator failed: {name}")
            hashes = {p.name: sha(p) for p in fx_dir.glob("*.bin")}
            if hashes != info["fixtures"]:
                raise ValueError(f"Fixture digest mismatch: {name}")
            result["references"][name] = {"generator_sha256": sha(reference), "files": hashes, "step": step}
            derivation = adapt_harness(original, adapted / (name.lower() + ".c"), profile["backend"], profile["compiler"])
            result["harness_derivations"][name] = derivation

        src = repo / "Source/QSC"
        for mode in profile["modes"]:
            print(f"Profile {args.profile}, mode {mode}", flush=True)
            md = out / mode
            md.mkdir()
            suffix = ".obj" if profile["compiler"] == "msvc" else ".o"
            exesuffix = ".exe" if profile["compiler"] == "msvc" else ""
            flags = compiler_flags(profile, mode)
            build = {"mode": mode, "flags": flags, "compile_units": [], "components": [],
                     "status": "incomplete"}
            result["builds"].append(build)
            objects = []
            msbuild_release = mode == "release" and bool(profile.get("msbuild_configuration"))
            if msbuild_release:
                flags += ["/MT"]
                build["msbuild"] = build_msbuild(profile, repo, md, limits)
                if build["msbuild"]["status"] != "pass":
                    build["status"] = "msbuild_configuration_incomplete"
                    continue
                objects.append(md / "QSC.lib")
                build["symbol_evidence"] = {"status": "pass", "scope": "static-library linker member table",
                                            "native_symbol_checks": build["msbuild"]["native_symbol_checks"]}
            else:
                for n in SOURCES:
                    obj = md / (Path(n).stem + suffix)
                    step = compile_obj(compiler, profile, flags, src, src / n, obj, md / (Path(n).stem + "-compile.log"), limits["compile"])
                    step["source"] = "Source/QSC/" + n
                    if step["exit_code"] == 0:
                        step["object_sha256"] = sha(obj)
                        objects.append(obj)
                    build["compile_units"].append(step)
                if len(objects) != len(SOURCES):
                    build["status"] = "compile_failed"
                    continue
                build["symbol_evidence"] = inspect_symbols(profile, objects[0], md)
            for name, info in manifest["components"].items():
                print(f"  {name}", flush=True)
                cd = md / name
                cd.mkdir()
                obj = cd / (name.lower() + suffix)
                exe = cd / ("qualification" + exesuffix)
                item = {"component": name, "status": "incomplete", "expected_groups": len(info["expected_group_ids"])}
                build["components"].append(item)
                item["compile"] = compile_obj(compiler, profile, flags, src, adapted / (name.lower() + ".c"),
                                              obj, cd / "compile.log", limits["compile"])
                if item["compile"]["exit_code"] != 0:
                    item["status"] = "compile_failed"
                    print(f"  {name}: harness compile failed (see {mode}/{name}/compile.log)", flush=True)
                    continue
                item["harness_object_sha256"] = sha(obj)
                text = (cd / "compile.log").read_text(encoding="utf-8", errors="replace")
                item["feature_messages"] = dict(re.findall(r"KECCAK_FEATURE (\w+)=(0|1)", text))
                required = result["harness_derivations"][name]["required_macros"]
                forbidden = result["harness_derivations"][name]["forbidden_macros"]
                if not all(item["feature_messages"].get(x) == "1" for x in required) or not all(item["feature_messages"].get(x) == "0" for x in forbidden):
                    item["status"] = "backend_identity_unconfirmed"
                    continue
                item["link"] = link_exe(compiler, profile, mode, [obj, *objects], exe, cd / "link.log", limits["compile"])
                if item["link"]["exit_code"] != 0:
                    item["status"] = "link_failed"
                    continue
                item["binary_sha256"] = sha(exe)
                environment = dict(os.environ)
                if mode in ("asan", "asan-ubsan"):
                    environment["ASAN_OPTIONS"] = "halt_on_error=1"
                    if mode == "asan-ubsan":
                        # LeakSanitizer cannot inspect processes in the local ptrace-restricted workspace.
                        # Hosted profiles retain leak checking; ASan and UBSan stay enabled in both.
                        environment["ASAN_OPTIONS"] += ":detect_leaks=0" if args.local_snapshot else ":detect_leaks=1"
                    item["sanitizer_environment"] = {"ASAN_OPTIONS": environment["ASAN_OPTIONS"]}
                    if mode == "asan-ubsan":
                        environment["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
                        item["sanitizer_environment"]["UBSAN_OPTIONS"] = environment["UBSAN_OPTIONS"]
                item["execute"] = run([exe], fixtures / name, cd / "run.log", limits["execute"], environment)
                text = (cd / "run.log").read_text(encoding="utf-8", errors="replace")
                groups = [dict(outcome=a, id=b, name=c) for a, b, c in TEST_LINE.findall(text)]
                item["groups"] = groups
                ordered_matches = [x["id"] for x in groups] == info["expected_group_ids"]
                group_passes = sum(x["outcome"] == "PASS" for x in groups) if ordered_matches else 0
                clean = not re.search(r"AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:", text)
                item["status"] = ("pass" if ordered_matches and item["execute"]["exit_code"] == 0 and
                                  group_passes == len(info["expected_group_ids"]) and "Summary: PASS" in text and clean else "failed")
                item["named_groups_passed"] = group_passes
                result["named_groups_passed"] += group_passes
            if mode == "coverage" and all(x["status"] == "pass" for x in build["components"]):
                build["coverage"] = summarize_coverage(md, profile, objects[0], result)
            build["status"] = ("pass" if build["symbol_evidence"]["status"] == "pass" and
                               len(build["components"]) == len(manifest["components"]) and
                               all(x["status"] == "pass" for x in build["components"]) and
                               (mode != "coverage" or build.get("coverage", {}).get("status") == "measured") else "incomplete")
        if args.integrate and profile["full_integration_requested"]:
            if args.local_snapshot:
                raise ValueError("Full integration requires a verified Git checkout")
            result["integration"] = integration(profile, repo, compiler, out, limits)
        else:
            result["integration"] = {"status": "not_requested"}
        if (all(x["status"] == "pass" for x in result["builds"]) and
            result["named_groups_passed"] == result["named_groups_expected"] and
            (not args.integrate or not profile["full_integration_requested"] or result["integration"]["status"] == "pass")):
            result["status"] = "pass"
    except Exception:
        result["error"] = traceback.format_exc()
        result["status"] = "incomplete"
        print(result["error"], file=sys.stderr, flush=True)
    result["finished_utc"] = datetime.now(timezone.utc).isoformat()
    return finish(out, result)


if __name__ == "__main__":
    sys.exit(main())
