"""QSA-10A / QSA-10B source-pinned native, sanitizer and independent reference runner."""
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "Source/QSC"
TEST = ROOT / "Source/QSCTest"
BASE = "edaab8bed402a08d1c2716492545553abf59afb0"
COMPONENTS = ROOT / "Assurance/Components"
REF = Path(__file__).with_name("reference_ecc.py")
COMMON = ("aes", "sha2", "sha3", "intutils", "memutils", "csp", "transpose", "donna128", "async", "cpuidex", "sysutils", "stringutils", "consoleutils")
CORE = ("ecdhp256","ecdhp384","ecdhp521","ecdsap256","ecdsap384","ecdsap521","ed25519","ed448","eddh25519","eddh448","eddsa25519","eddsa448")
PORTABLE = ("QSC_ECDH_P256_PORTABLE","QSC_ECDHP384_FORCE_PORTABLE","QSC_ECDHP521_FORCE_PORTABLE","QSC_ECDSAP256_FORCE_PORTABLE=1","QSC_ECDSAP384_FORCE_PORTABLE","QSC_ECDSAP521_FORCE_PORTABLE","QSC_EDDH448_FORCE_PORTABLE","QSC_ED448_FORCE_PORTABLE")
ACCELERATED = ("QSC_ECDSAP256_USE_INTRINSICS=1","QSC_ECDSAP256_ENABLE_BMI2=1","QSC_ECDSAP256_USE_SIMD=1","QSC_ECDSAP256_ENABLE_AVX2=1")
CONFIGS = (
    ("prime", "P256", ("QSC_ECDH_S1P256","QSC_ECDSA_S1P256"), ("ecdh","ecdsa"), "ECC-P", "ECDH-P256 | ECDSA-P256"),
    ("prime", "P384", ("QSC_ECDH_S3P384","QSC_ECDSA_S3P384"), ("ecdh","ecdsa"), "ECC-P", "ECDH-P384 | ECDSA-P384"),
    ("prime", "P521", ("QSC_ECDH_S5P521","QSC_ECDSA_S5P521"), ("ecdh","ecdsa"), "ECC-P", "ECDH-P521 | ECDSA-P521"),
    ("edwards", "25519", ("QSC_EDDH_S1EC25519","QSC_EDDSA_S1EC25519"), ("eddh","eddsa"), "ECC-Edwards", "EDDH-P25519 | EDDSA-25519"),
    ("edwards", "448", ("QSC_EDDH_S3EC448","QSC_EDDSA_S3EC448"), ("eddh","eddsa"), "ECC-Edwards", "EDDH-P448 | EDDSA-448"),
)

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("compiler", choices=("gcc","clang","msvc","apple-clang"))
    parser.add_argument("backend", choices=("native","portable","accelerated"))
    parser.add_argument("profile", choices=("release","sanitizer"))
    parser.add_argument("destination", type=Path)
    parser.add_argument("--local-snapshot", action="store_true", help="Use the separately materialized, hash-checked source snapshot; not a CI qualification.")
    parser.add_argument("--family", choices=("all","prime","edwards"), default="all")
    args = parser.parse_args()
    out = args.destination.resolve()
    out.mkdir(parents=True, exist_ok=False)
    windows = args.compiler == "msvc"
    linux = platform.system() == "Linux"
    cc = {"gcc":"gcc-14","clang":"clang-18","apple-clang":"clang","msvc":"cl"}[args.compiler]
    if args.local_snapshot:
        cc = {"gcc":"gcc","clang":"clang","apple-clang":"clang","msvc":"cl"}[args.compiler]
    mode = "/D" if windows else "-D"
    objext = ".obj" if windows else ".o"
    arch = platform.machine().lower()
    defines = list(PORTABLE if args.backend=="portable" else ACCELERATED if args.backend=="accelerated" else ())
    record = dict(campaign="QSA-10A/QSA-10B", source_commit=BASE, assurance_commit=os.getenv("GITHUB_SHA"),
                  compiler=args.compiler, architecture=platform.machine(), platform=platform.platform(), backend=args.backend,
                  profile=args.profile, scope=args.family, source_mode="local_snapshot" if args.local_snapshot else "git_pinned",
                  compile_definitions=defines, status="incomplete", commands=[], results=[])

    def run(argv, name, cwd=out, accepted=(0,), timeout=1800):
        cmd = [str(v) for v in argv]
        log = out/(name+".log")
        entry = dict(argv=cmd, log=log.name)
        record["commands"].append(entry)
        with log.open("wb") as f:
            proc = subprocess.run(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT, timeout=timeout)
        entry["exit_code"] = proc.returncode
        text = log.read_text(errors="replace")
        if proc.returncode not in accepted:
            print(text[-13000:], flush=True)
            raise RuntimeError(name+" failed (exit "+str(proc.returncode)+")")
        return text

    try:
        if not args.local_snapshot:
            run(["git","-C",ROOT,"diff","--exit-code",BASE,"HEAD","--","Source","CMakeLists.txt","cmake"],"protected-source")
        if args.backend == "accelerated" and arch not in ("x86_64","amd64"):
            raise RuntimeError("Accelerated ECDSA P-256 configuration requires x86-64")
        if linux and Path("/proc/cpuinfo").exists():
            cpu = Path("/proc/cpuinfo").read_text()
            (out/"cpuinfo.log").write_text(cpu)
            if args.backend == "accelerated":
                flags = [set(x.split()) for x in re.findall(r"^flags\s*:\s*(.*)$",cpu,re.M)]
                if not flags or any(not {"avx2","bmi2","pclmulqdq"} <= f for f in flags):
                    raise RuntimeError("Requested x86 capabilities unavailable")
        elif windows:
            run(["systeminfo"],"host-inventory")
        else:
            run(["sysctl","hw.machine"],"host-inventory")
        run([cc,"/Bv"] if windows else [cc,"--version"],"compiler-version",accepted=(0,2) if windows else (0,))
        run([sys.executable,"-c","import cryptography; from cryptography.hazmat.backends.openssl.backend import backend; print(cryptography.__version__, backend.openssl_version_text())"],"reference-version")
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1:detect_leaks=1" if linux else "halt_on_error=1"
        os.environ["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        if windows:
            flags = [cc,"/nologo","/std:c11","/O2","/DNDEBUG","/D_CRT_SECURE_NO_WARNINGS","/Gy","/I"+str(SRC),"/I"+str(TEST)]
            linker = ["/link","/INCREMENTAL:NO","/OPT:REF","/STACK:8388608","Bcrypt.lib","Advapi32.lib","Psapi.lib","User32.lib","Ws2_32.lib","Iphlpapi.lib","Shlwapi.lib","Netapi32.lib","Crypt32.lib"]
            link_flags = [cc,"/nologo"]
            if args.backend=="accelerated":
                flags += ["/arch:AVX2"]
            if args.profile=="sanitizer":
                flags += ["/fsanitize=address","/Zi"]
        else:
            flags=[cc,"-std=gnu11","-O2","-g","-DNDEBUG","-ffunction-sections","-fdata-sections","-I"+str(SRC),"-I"+str(TEST)]
            link_flags=[cc]
            linker=["-pthread","-lm","-Wl,--gc-sections","-ldl"] if linux else ["-pthread","-lm","-Wl,-dead_strip"]
            if arch in ("x86_64","amd64"):
                flags += ["-march=x86-64","-mno-avx"] if args.backend!="accelerated" else ["-mavx2","-mbmi2","-mpclmul"]
            if args.profile=="sanitizer":
                san=["-fsanitize=address,undefined","-fno-sanitize-recover=all","-fno-omit-frame-pointer"]
                flags += san
                link_flags += san
                if linux:
                    flags += ["-fno-pie"]
                    link_flags += ["-no-pie"]
        record["instrumentation"] = (["AddressSanitizer"] if windows else ["AddressSanitizer","UndefinedBehaviorSanitizer"]) if args.profile=="sanitizer" else []
        record["compiler_flags"] = flags
        flags += [mode+d for d in defines]
        shared = out/"Objects"
        shared.mkdir()

        def compile_source(src, directory, extra, prefix):
            obj = directory/(src.stem+objext)
            arg = [*flags,*[mode+d for d in extra]]
            arg += ["/c",src,"/Fo:"+str(obj)] if windows else ["-c",src,"-o",obj]
            run(arg,prefix+"-"+src.stem,directory)
            return obj

        selected_core = CORE if args.family=="all" else CORE[:6] if args.family=="prime" else CORE[6:]
        static_sources = [SRC/(n+".c") for n in (*COMMON,*selected_core)] + [TEST/"nistrng.c",TEST/"testutils.c"]
        # All parameter-specific implementations are independent of generic selector macros.
        inputs = set(static_sources)
        for cfg in CONFIGS:
            family, label, selectors, wrappers, component, expected_header = cfg
            if args.family in ("all",family):
                inputs.update(SRC/(n+".c") for n in wrappers)
                inputs.update(TEST/(n+"_test.c") for n in wrappers)
                inputs.add(COMPONENTS/component/"Harness/functional.c")
        inputs.update(p for p in SRC.glob("*.h") if p.stem in (*COMMON,*CORE,"qsccommon","intrinsics","ed448base","ecdh","ecdsa","eddh","eddsa"))
        inputs.update(TEST/(n+".h") for n in ("nistrng","testutils","qsctestcommon","ecdh_test","ecdsa_test","eddh_test","eddsa_test"))
        inputs.update((Path(__file__),REF))
        record["source_sha256"] = {str(p.relative_to(ROOT)):digest(p) for p in sorted(inputs)}
        objects = [compile_source(src,shared,(),"common") for src in static_sources]
        for family,label,selectors,wrappers,component,expected_header in CONFIGS:
            if args.family not in ("all",family):
                continue
            directory = out/label
            directory.mkdir()
            executable = directory/("qualify.exe" if windows else "qualify")
            entry = dict(family=family,configuration=label,selectors=selectors,status="incomplete")
            record["results"].append(entry)
            try:
                harness = COMPONENTS/component/"Harness/functional.c"
                members = [SRC/(n+".c") for n in wrappers] + [TEST/(n+"_test.c") for n in wrappers] + [harness]
                specific = [compile_source(src,directory,selectors,label) for src in members]
                cmd = [*link_flags,*[str(o) for o in (*objects,*specific)]]
                cmd += ["/Fe:"+str(executable),*linker] if windows else [*linker,"-o",executable]
                run(cmd,label+"-link",directory)
                entry["binary_sha256"]=digest(executable)
                log = run([executable],label+"-run",directory)
                print(log,flush=True)
                expected = re.findall(r'printf\("PASS (QSA-[A-Z0-9-]+) ',harness.read_text())
                actual = re.findall(r"^PASS (QSA-[A-Z0-9-]+) ",log,re.M)
                entry["native_tests"]=actual
                if len(actual)!=len(expected) or actual!=expected or len(set(actual))!=len(actual) or expected_header not in log or "SUMMARY 0 failed" not in log:
                    raise RuntimeError("Named native test or selector mismatch")
                reference = run([sys.executable,REF,family,out/(label+"-run.log")],label+"-reference",directory)
                print(reference,flush=True)
                entry["reference_tests"]=re.findall(r"^PASS (QSA-[A-Z0-9-]+) ",reference,re.M)
                if len(entry["reference_tests"])!=(6 if family=="prime" else 4) or "SUMMARY 0 failed" not in reference:
                    raise RuntimeError("Incomplete independent reference comparison")
                entry["status"]="pass"
            except Exception as error:
                entry["status"]="fail"
                entry["error"]=str(error)
                print(str(error),flush=True)
        if not record["results"] or any(r["status"]!="pass" for r in record["results"]):
            raise RuntimeError("One or more selector configurations failed")
        record["status"]="executed_review_pending"
    except Exception as error:
        record["error"]=str(error)
        raise
    finally:
        (out/"results.json").write_text(json.dumps(record,indent=2)+"\n",encoding="utf-8")
        (out/"SHA256SUMS").write_text("".join(f"{digest(p)}  {p.relative_to(out).as_posix()}\n" for p in sorted(out.rglob("*")) if p.is_file() and p.name!="SHA256SUMS"),encoding="utf-8")

if __name__=="__main__":
    main()
