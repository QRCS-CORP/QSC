"""Prepare a source-pinned archive of accepted assurance evidence on GitHub."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[3]


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_directory(directory, source, run_id):
    files = set()
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split("  ", 1)
        if Path(name).name != name or name in files or sha(directory / name) != expected:
            raise RuntimeError("Evidence integrity mismatch: " + name)
        files.add(name)
    if "results.json" in files:
        record = json.loads((directory / "results.json").read_text())
        if record["source_commit"] != source or str(record["workflow_run_id"]) != str(run_id):
            raise RuntimeError("Evidence source or execution mismatch")
        for name, expected in record.get("artifacts", {}).items():
            if name not in files or sha(directory / name) != expected:
                raise RuntimeError("Recorded artifact digest mismatch: " + name)
        return record
    return None


def main():
    manifest_file = Path(sys.argv[1]).resolve()
    work = Path(sys.argv[2]).resolve()
    work.mkdir(parents=True, exist_ok=False)
    package = work / "qsa01a-evidence"
    package.mkdir()
    manifest = json.loads(manifest_file.read_text())
    source = manifest["source_commit"]
    subprocess.run(["git", "-C", str(ROOT), "diff", "--exit-code", source, "HEAD", "--", "Source", "CMakeLists.txt"], check=True)
    shutil.copytree(manifest_file.parent, package / "summary")
    shutil.copytree(ROOT / "Assurance/Common/Toolchain", package / "toolchain")
    campaigns = package / "campaigns"
    campaigns.mkdir()
    index = []
    for item in manifest["campaigns"]:
        label = item["discipline"]
        aid = item["artifact_id"]
        run_id = item["run_id"]
        archive = work / (label + ".zip")
        with archive.open("wb") as stream:
            subprocess.run(["gh", "api", f"repos/QRCS-CORP/QSC/actions/artifacts/{aid}/zip"], stdout=stream, check=True)
        if sha(archive) != item["artifact_sha256"]:
            raise RuntimeError("GitHub archive digest mismatch: " + label)
        folder = campaigns / label
        folder.mkdir()
        with zipfile.ZipFile(archive) as z:
            for member in z.infolist():
                if not (folder / member.filename).resolve().is_relative_to(folder):
                    raise RuntimeError("Unexpected archive member path")
            z.extractall(folder)
        records = []
        for checksum in folder.rglob("SHA256SUMS"):
            record = validate_directory(checksum.parent, source, run_id)
            if record is not None:
                records.append(record)
        if not records:
            raise RuntimeError("Missing primary result: " + label)
        if label == "functional_sanitizer_coverage_static":
            valid = any(r["status"] == "pass" and len(r.get("runs", [])) == 2 and all(len(t.get("cases", [])) == 12 for t in r["runs"]) for r in records)
            valid = valid and any(r["status"] == "executed_review_pending" and r["stages"]["QSC-SHA3-COV-001"]["status"] == "executed" for r in records)
            reconciliation = list(folder.rglob("closeout.json"))
            valid = valid and len(reconciliation) == 1 and json.loads(reconciliation[0].read_text())["prior_evidence_integrity"] == "verified"
        elif label == "retained_binary_and_static":
            valid = any(r["stages"]["QSC-SHA3-BINARY-001"]["binary_sha256"] == item["retained_binary_sha256"] and r["stages"]["QSC-SHA3-STATIC-001"]["status"] == "executed_no_diagnostics" for r in records)
        elif label == "timing":
            valid = any(r["status"] == "screening_completed" and r["controls_qualified"] for r in records)
        elif label in ("formal_c", "formal_binary"):
            valid = any(r["status"] == "verified" and r["controls_qualified"] and sum(t["status"] == "verified" for t in r["tests"]) == item["targets_verified"] for r in records)
        else:
            raise RuntimeError("Unsupported evidence discipline")
        if not valid:
            raise RuntimeError("Evidence acceptance mismatch: " + label)
        index.append({"discipline": label, "run_id": run_id, "artifact_id": aid, "artifact_sha256": item["artifact_sha256"],
                      "verified_result_records": len(records), "status": "accepted"})
        archive.unlink()
    result = {"schema_version": "1.0", "source_commit": source,
              "assurance_commit": os.getenv("GITHUB_SHA"), "workflow_run_id": os.getenv("GITHUB_RUN_ID"),
              "campaigns": index, "status": "accepted"}
    (package / "archive-index.json").write_text(json.dumps(result, indent=2) + "\n")
    (package / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.relative_to(package).as_posix()}\n" for p in sorted(package.rglob("*")) if p.is_file() and p != package/"SHA256SUMS"))
    output = work / "qsa01a-evidence.tar.gz"
    with tarfile.open(output, "w:gz") as tar:
        tar.add(package, arcname=package.name)
    (work / "qsa01a-evidence.tar.gz.sha256").write_text(sha(output) + "  " + output.name + "\n")
    print(json.dumps(result, indent=2))
    print("Archive SHA-256: " + sha(output))
    print("Archive size: " + str(output.stat().st_size))


if __name__ == "__main__":
    main()
