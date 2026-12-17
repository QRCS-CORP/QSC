"""Execute fixed QSC qualification groups and preserve aggregate evidence only."""

import argparse
import collections
import hashlib
import gzip
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[4]
BASE = "71c7cb2ebe36b2105839d98e6e4ec0b8aea847ef"
ENCODING_IDS = (
    "QSA-11A-BASE64-001", "QSA-11A-BER-001", "QSA-11A-DER-001",
    "QSA-11A-HEX-001", "QSA-11A-PEM-001", "QSA-11A-REFERENCE-001",
    "QSA-11A-OID-001",
)
X509_IDS = (
    "QSA-11B-CORE-001", "QSA-11B-CSR-001", "QSA-11B-PEM-001",
    "QSA-11B-CRL-001", "QSA-11B-POLICY-001", "QSA-11B-INTEROP-001",
    "QSA-11B-ENCODING-001", "QSA-11B-PQC-001", "QSA-11B-ECDSA-001",
    "QSA-11B-SLH-DSA-001",
)


def hash_file(path):
    """Return the SHA-256 of a recorded executable or evidence file."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_command(args):
    """Execute a build or source identity command and require success."""
    subprocess.run(args, cwd=ROOT, check=True, timeout=1200)


def execute_group(executable, expected):
    """Run the fixed native console and record only group dispositions and counts."""
    try:
        finished = subprocess.run(
            [str(executable)], cwd=ROOT / "Source" / "QSCTest",
            capture_output=True, text=True, errors="replace", timeout=900,
        )
        matches = re.findall(r"(?m)^QSA11 (PASS|FAIL) (QSA-[0-9A-Z-]+)\s*$", finished.stdout)
        values = {name: disposition.lower() for disposition, name in matches}
        records = [{"test_id": name, "status": values.get(name, "not_completed")} for name in expected]
        for entry in records:
            print("QUALIFICATION", entry["test_id"], entry["status"], flush=True)
        count = re.search(r"(?m)^QSA11 OID COUNT ([0-9]+)\s*$", finished.stdout)
        success = (
            finished.returncode == 0 and len(matches) == len(expected)
            and set(values) == set(expected) and all(item["status"] == "pass" for item in records)
            and "QSA11 SUMMARY PASS" in finished.stdout
        )
        return {
            "status": "pass" if success else "review_required",
            "return_code": finished.returncode,
            "binary_sha256": hash_file(executable),
            "groups": records,
            "oid_count": int(count.group(1)) if count else None,
        }
    except subprocess.TimeoutExpired:
        return {"status": "resource_limit", "groups": [{"test_id": name, "status": "not_completed"} for name in expected]}


def collect_coverage(build):
    """Aggregate GCOV line and branch counts without retaining per-line reports."""
    source_name = re.compile(r"(asn1|encoding|oid|x509[^/]*)\.c")
    totals = {"line_covered": 0, "line_total": 0, "branch_covered": 0, "branch_total": 0}
    recorded = set()
    expected = {
        source.name for source in (ROOT / "Source" / "QSC").glob("*.c")
        if source_name.fullmatch(source.name)
    }
    notes = sorted(
        note for note in build.rglob("*.gcno")
        if "qsc.dir" in note.parts and source_name.fullmatch(note.name.removesuffix(".gcno"))
    )
    if not notes:
        return {"status": "no_coverage_objects"}
    with tempfile.TemporaryDirectory(prefix="qsa11-gcov-") as scratch:
        for note in notes:
            result = subprocess.run(
                ["gcov", "--json-format", "--branch-probabilities", "--branch-counts", str(note)],
                cwd=scratch, capture_output=True, text=True, timeout=180,
            )
            if result.returncode != 0:
                return {"status": "not_recorded", "return_code": result.returncode}
            reports = list(pathlib.Path(scratch).glob("*.gcov.json.gz"))
            if len(reports) != 1:
                return {"status": "unexpected_report_count"}
            report = reports[0]
            with gzip.open(report, "rt", encoding="utf-8") as stream:
                payload = json.load(stream)
            report.unlink()
            for item in payload["files"]:
                name = pathlib.Path(item["file"]).name
                if name != note.name.removesuffix(".gcno") or name in recorded:
                    continue
                recorded.add(name)
                for line in item["lines"]:
                    totals["line_total"] += 1
                    totals["line_covered"] += int(line["count"] > 0)
                    for branch in line.get("branches", []):
                        totals["branch_total"] += 1
                        totals["branch_covered"] += int(branch["count"] > 0)
    if not expected or recorded != expected:
        return {"status": "incomplete_source_inventory"}
    return {**totals, "source_files": len(recorded)}


def main():
    """Configure the source-pinned build, run the fixed suites, and retain a receipt."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("release", "sanitizer", "coverage"), required=True)
    parser.add_argument("--compiler", choices=("gcc", "clang", "msvc", "apple-clang"), required=True)
    parser.add_argument("--pq-profile", choices=("1", "3", "5"), default="1")
    parser.add_argument("--openssl", action="store_true")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    build = out.parent / (out.name + "-build")
    config = "Release" if args.profile == "release" else "Debug"
    record = {
        "campaign": "QSA-11A/QSA-11B", "source_commit": BASE,
        "assurance_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "profile": args.profile, "compiler_family": args.compiler,
        "platform": platform.platform(), "architecture": platform.machine(),
        "pq_profile": args.pq_profile, "openssl_requested": args.openssl,
        "status": "incomplete", "results": {},
    }
    code = 1
    try:
        build_command(["git", "diff", "--exit-code", BASE, "HEAD", "--", "Source", "CMakeLists.txt"])
        build_options = [
            "cmake", "-S", str(pathlib.Path(__file__).resolve().parent), "-B", str(build),
            "-DCMAKE_BUILD_TYPE=" + config, "-DQSA11_PQ_PROFILE=" + args.pq_profile,
            "-DQSA11_OPENSSL=" + ("ON" if args.openssl else "OFF"),
        ]
        if args.compiler == "msvc":
            build_options += ["-A", "x64"]
        else:
            compiler = "clang" if args.compiler == "apple-clang" else args.compiler
            build_options += ["-DCMAKE_C_COMPILER=" + compiler]
        if args.profile == "sanitizer":
            sanitizer = "-fsanitize=address,undefined -fno-omit-frame-pointer"
            build_options += ["-DCMAKE_C_FLAGS=" + sanitizer, "-DCMAKE_EXE_LINKER_FLAGS=" + sanitizer]
            os.environ["ASAN_OPTIONS"] = "halt_on_error=1"
            os.environ["UBSAN_OPTIONS"] = "halt_on_error=1"
        if args.profile == "coverage":
            build_options += ["-DCMAKE_C_FLAGS=--coverage -O0 -g", "-DCMAKE_EXE_LINKER_FLAGS=--coverage"]
        record["configure_command"] = build_options
        build_command(build_options)
        build_command(["cmake", "--build", str(build), "--config", config, "--parallel", "2"])
        suffix = ".exe" if os.name == "nt" else ""
        if args.openssl and shutil.which("openssl"):
            record["openssl"] = subprocess.check_output(["openssl", "version"], text=True).strip()
        encoding_expected = ENCODING_IDS + (("QSA-11A-OPENSSL-001",) if args.openssl else ())
        record["results"]["encoding"] = execute_group(build / "bin" / ("qsa11_encoding" + suffix), encoding_expected)
        record["results"]["x509"] = execute_group(build / "bin" / ("qsa11_x509" + suffix), X509_IDS)
        if args.profile == "coverage":
            record["coverage"] = collect_coverage(build)
        coverage_recorded = (
            args.profile != "coverage"
            or (record.get("coverage", {}).get("line_total", 0) > 0
                and record.get("coverage", {}).get("branch_total", 0) > 0)
        )
        record["status"] = "pass" if coverage_recorded and all(value["status"] == "pass" for value in record["results"].values()) else "review_required"
        code = 0 if record["status"] == "pass" else 1
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as error:
        record["status"] = "build_or_runner_incomplete"
        record["error_type"] = type(error).__name__
    finally:
        counts = collections.Counter(group["status"] for value in record["results"].values() for group in value.get("groups", []))
        record["group_counts"] = dict(counts)
        print("QSA11 RESULT", json.dumps({"status": record["status"], "group_counts": record["group_counts"], "coverage": record.get("coverage")}), flush=True)
        (out / "results.json").write_text(json.dumps(record, indent=2) + "\n")
        (out / "SHA256SUMS").write_text(hash_file(out / "results.json") + "  results.json\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
