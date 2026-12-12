"""QSA-04 archival publication. No qualification workloads are executed."""
import hashlib
import json
import re
import stat
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path("Assurance/Components/RCS")
RESULTS = ROOT / "Results"
ARCHIVES = RESULTS / "Archives"
INVENTORY = json.loads((RESULTS / "retention-inventory.json").read_text(encoding="utf-8"))
SUPERSEDED = {16491373987, 16492546259, 16493136644, 16493236636, 16493721835}
REPOSITORY = "QRCS-CORP/QSC"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")

def safe_member(name):
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or "\\" in name:
        raise ValueError("unsafe archive member path")
    return p

def retain():
    ARCHIVES.mkdir(parents=True, exist_ok=True)
    entries = []
    manifests = 0
    total_members = 0
    for run in INVENTORY["campaigns"]:
        for artifact in run["artifacts"]:
            aid = artifact["artifact_id"]
            path = ARCHIVES / ("github-actions-artifact-%d.zip" % aid)
            if not path.exists():
                data = subprocess.check_output(["gh", "api", "repos/%s/actions/artifacts/%d/zip" % (REPOSITORY, aid)])
                path.write_bytes(data)
            data = path.read_bytes()
            assert len(data) == artifact["size_bytes"], aid
            assert "sha256:" + digest(data) == artifact["digest"], aid
            out = RESULTS / "Executions" / str(aid)
            members = {}
            with zipfile.ZipFile(path) as z:
                for member in z.infolist():
                    name = member.filename
                    safe_member(name)
                    if member.is_dir():
                        continue
                    assert not stat.S_ISLNK(member.external_attr >> 16), aid
                    assert name not in members, aid
                    content = z.read(member)
                    members[name] = {"path": name, "size_bytes": len(content), "sha256": digest(content)}
                    if name.endswith((".log", ".stderr", ".json", ".ini", ".toml", ".txt", ".smt2", ".jsonl")):
                        assert not re.search(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16})\b", content), aid
                        assert not re.search(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", content), aid
                        if len(content) <= 262144 and name.endswith((".log", ".stderr", ".json")):
                            target = out / name
                            target.parent.mkdir(parents=True, exist_ok=True)
                            target.write_bytes(content)
                count = 0
                for name in members:
                    if PurePosixPath(name).name == "SHA256SUMS":
                        base = PurePosixPath(name).parent
                        for line in z.read(name).decode("utf-8").splitlines():
                            if not line.strip():
                                continue
                            sha, rel = line.split(maxsplit=1)
                            rel = rel.lstrip("*")
                            target = str(base / safe_member(rel))
                            assert members[target]["sha256"] == sha.lower(), (aid, target)
                            count += 1
                assert count > 0, aid
                raw_members = [n for n in members if PurePosixPath(n).name == "results.json"]
                assert len(raw_members) == 1, (aid, raw_members)
                raw_member = raw_members[0]
                raw_bytes = z.read(raw_member)
                raw = json.loads(raw_bytes)
                out.mkdir(parents=True, exist_ok=True)
                (out / "results.json").write_bytes(raw_bytes)
                assert raw.get("source_commit", INVENTORY["source_commit"]) == INVENTORY["source_commit"], aid
                assert raw.get("assurance_commit", run["assurance_commit"]) == run["assurance_commit"], aid
            manifests += count
            total_members += len(members)
            entries.append({
                "artifact_id": aid, "run_id": run["run_id"], "name": artifact["name"],
                "attempt": int(artifact["name"].rsplit("-", 1)[-1]),
                "source_commit": INVENTORY["source_commit"], "assurance_commit": run["assurance_commit"],
                "selection": "superseded" if aid in SUPERSEDED else "current",
                "original_status": raw.get("status", "recorded"),
                "archive_path": str(path.relative_to(RESULTS)), "size_bytes": len(data),
                "sha256": digest(data), "github_digest_match": True,
                "internal_manifest_entries_verified": count, "raw_result_member": raw_member,
                "raw_result": str((out / "results.json").relative_to(ROOT)),
                "members": list(members.values())})
    assert len(entries) == 55 and manifests == 951 and total_members == 1022
    entries.sort(key=lambda a: a["artifact_id"])
    save(RESULTS / "artifacts.json", {"schema_version": "1.0", "component": "RCS", "path_base": "Results", "archives": entries})
    (ARCHIVES / "SHA256SUMS").write_text("".join("%s  %s\n" % (a["sha256"], Path(a["archive_path"]).name) for a in entries), encoding="utf-8")
    save(RESULTS / "retention-verification.json", {"schema_version": "1.0", "archives": len(entries), "archive_bytes": sum(a["size_bytes"] for a in entries), "internal_manifest_entries_verified": manifests, "members": total_members, "status": "verified", "qualification_tests_executed": 0, "publication_acceptance": "held"})
    lines = ["# RCS primary evidence index", "", "Original Actions archives and exact compact execution records. The five superseded archives remain available as historical provenance. The archive integrity gate is distinct from technical acceptance.", "", "| Artifact | Run | Selection | Raw record | Original ZIP |", "|---:|---:|---|---|---|"]
    for a in entries:
        lines.append("| %d | [%d](https://github.com/QRCS-CORP/QSC/actions/runs/%d) | %s | [results](Executions/%d/results.json) | [ZIP](%s) |" % (a["artifact_id"], a["run_id"], a["run_id"], a["selection"], a["artifact_id"], a["archive_path"]))
    (RESULTS / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Verified %d original archives, %d member hashes and %d internal manifest entries" % (len(entries), total_members, manifests))

if __name__ == "__main__":
    retain()
