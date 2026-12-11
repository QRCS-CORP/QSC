"""Reconcile and validate primary evidence from completed QSC GitHub campaigns."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(directory):
    directory = directory.resolve()
    seen = set()
    for line in (directory/"SHA256SUMS").read_text().splitlines():
        expected, name = line.split("  ", 1)
        if Path(name).name != name or name in seen or digest(directory/name) != expected:
            raise RuntimeError("Artifact integrity mismatch: "+name)
        seen.add(name)
    if "results.json" not in seen:
        raise RuntimeError("Missing results integrity record")
    record = json.loads((directory/"results.json").read_text())
    for name, expected in record.get("artifacts",{}).items():
        if name not in seen or digest(directory/name) != expected:
            raise RuntimeError("Result artifact identity mismatch: "+name)
    return record


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = "9f152147ba5cec62b443753dad9df3e1886da880"
    records = {}
    for label, arg in zip(("functional","analysis","timing","cbmc","extended_functional","extended_analysis"),sys.argv[2:],strict=True):
        directory = Path(arg)
        record = verify(directory)
        if record["source_commit"] != source:
            raise RuntimeError("Source identity mismatch: "+label)
        records[label] = record
        (out/(label+".json")).write_text(json.dumps(record,indent=2)+"\n")
    for label, run in (("functional",48143058050),("analysis",48152572844),("timing",48154865281),("cbmc",48184643077)):
        if str(records[label]["workflow_run_id"]) != str(run):
            raise RuntimeError("Unexpected workflow run: "+label)
    if records["functional"]["status"]!="pass" or records["timing"]["status"]!="screening_completed" or records["cbmc"]["status"]!="verified":
        raise RuntimeError("Prior evidence acceptance gate not satisfied")
    if records["extended_functional"]["status"]!="pass":
        raise RuntimeError("Extended functional gate not satisfied")
    original = records["analysis"]["stages"]["QSC-SHA3-COV-001"]["functions"]
    extended = records["extended_analysis"]["stages"]["QSC-SHA3-COV-001"]["functions"]
    def counts(rows):
        return {key:sum(r.get(key,0) for r in rows) for key in ("lines_hit","lines_total","branches_hit","branches_total")}
    summary = {"source_commit":source,"assurance_commit":os.getenv("GITHUB_SHA"),
               "workflow_run_id":os.getenv("GITHUB_RUN_ID"),
               "original_coverage":counts(original),"extended_coverage":counts(extended),
               "extended_functions":extended,"status":"verified_evidence_collected",
               "formal_binary_status":"separate_campaign",
               "prior_evidence_integrity":"verified"}
    (out/"closeout.json").write_text(json.dumps(summary,indent=2)+"\n")
    # Include selected tool identities and package versions from the executing runner.
    (out/"packages.txt").write_text(subprocess.check_output(["dpkg-query","-W"],text=True))
    (out/"SHA256SUMS").write_text("".join(digest(p)+"  "+p.name+"\n" for p in sorted(out.iterdir()) if p.is_file() and p.name!="SHA256SUMS"))
    print(json.dumps(summary,indent=2))
    return 0


if __name__=="__main__":
    sys.exit(main())
