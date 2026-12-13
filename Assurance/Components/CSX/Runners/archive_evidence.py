"""Retain the completed QSA-05A campaigns; no qualification execution."""
import hashlib
import json
import re
import stat
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

ROOT=Path("Assurance/Components/CSX")
R=ROOT/"Results"
A=R/"Archives"
snapshot=json.loads((R/"retention-inventory.json").read_text())
def sha(data):
    return hashlib.sha256(data).hexdigest()
def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2)+"\n",encoding="utf-8")
def safe(name):
    p=PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or "\\" in name:
        raise ValueError("Invalid archive path")
    return p
A.mkdir(parents=True,exist_ok=True)
entries=[]
tests={}
for artifact in snapshot["artifacts"]:
    aid=artifact["artifact_id"]
    path=A/f"github-actions-artifact-{aid}.zip"
    if not path.exists():
        path.write_bytes(subprocess.check_output(["gh","api",f"repos/QRCS-CORP/QSC/actions/artifacts/{aid}/zip"]))
    data=path.read_bytes()
    assert len(data)==artifact["size_bytes"] and "sha256:"+sha(data)==artifact["digest"],aid
    members={}
    with zipfile.ZipFile(path) as z:
        for m in z.infolist():
            name=m.filename
            safe(name)
            if m.is_dir():
                continue
            assert name not in members and not stat.S_ISLNK(m.external_attr>>16)
            content=z.read(m)
            if name.endswith((".log",".json",".txt",".stderr",".map",".smt2")):
                assert not re.search(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16})\b",content)
                assert not re.search(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",content)
            members[name]={"path":name,"size_bytes":len(content),"sha256":sha(content)}
        verified=0
        for name in members:
            if PurePosixPath(name).name=="SHA256SUMS":
                for line in z.read(name).decode("utf-8-sig").splitlines():
                    if not line.strip():
                        continue
                    h,n=line.split(maxsplit=1)
                    target=str(PurePosixPath(name).parent/safe(n.lstrip("*")))
                    assert members[target]["sha256"]==h.lower(),(aid,target)
                    verified+=1
        assert verified>0,aid
        raw_names=[n for n in members if PurePosixPath(n).name=="results.json"]
        assert len(raw_names)==1,(aid,raw_names)
        raw=z.read(raw_names[0])
        j=json.loads(raw)
        assert j.get("source_commit",snapshot["source_commit"])==snapshot["source_commit"]
        assert j.get("assurance_commit") in (None,artifact["assurance_commit"])
        dest=R/"Executions"/str(aid)/"results.json"
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(raw)
        entry=dict(artifact,archive_path=str(path.relative_to(ROOT)),raw_result=str(dest.relative_to(ROOT)),raw_result_member=raw_names[0],internal_manifest_entries_verified=verified,github_digest_match=True,original_status=j.get("status","recorded"),members=list(members.values()))
        entries.append(entry)
        def add(t,mode,obs):
            tests.setdefault(t,[]).append({"artifact_id":aid,"run_id":artifact["run_id"],"source_commit":snapshot["source_commit"],"assurance_commit":artifact["assurance_commit"],"selection":artifact["selection"],"mode":mode,"observed":obs,"raw_result":entry["raw_result"],"primary_archive":entry["archive_path"],"workflow":"https://github.com/QRCS-CORP/QSC/blob/"+artifact["assurance_commit"]+"/.github/workflows/"+artifact["workflow"]})
        for t in j.get("tests",[]):
            if isinstance(t,dict) and "id" in t:
                add(t["id"],j.get("mode","recorded"),t)
        for result in j.get("results",[]):
            for t in result.get("tests",[]):
                add(t["id"],result.get("mode","recorded"),t)
            if "key_bits" in result and "operation" in result:
                add("QSA-CSX-PERF-"+result["operation"].upper(),"measurement",result)
        if j.get("mode") in ("fuzz","thread"):
            add("QSA-CSX-"+j["mode"].upper()+"-001",j["mode"],{"status":j.get("status"),"metrics":j.get("metrics")})
        if "static_warning_count" in j:
            add("QSA-CSX-STATIC-001","static",{"warnings":j["static_warning_count"]})
            add("QSA-CSX-COVERAGE-001","coverage",{"scope":"see original coverage-report.log and gcov member"})
save(R/"artifacts.json",{"schema_version":"1.0","component":"CSX","archives":entries})
for key,executions in sorted(tests.items()):
    assert re.fullmatch(r"[A-Za-z0-9_-]+",key)
    save(R/"Tests"/(key+".json"),{"id":key,"component":"CSX","acceptance":"review_pending","executions":executions})
save(R/"results.json",{"schema_version":"1.0","component":"CSX","status":"completed_campaign_archived","source_commit":snapshot["source_commit"],"assurance_commit":snapshot["assurance_commit"],"run_id":snapshot["run_id"],"archives":len(entries),"internal_manifest_entries_verified":sum(x["internal_manifest_entries_verified"] for x in entries),"test_ids":len(tests),"indexed_execution_records":sum(map(len,tests.values())),"test_records":["Results/Tests/"+key+".json" for key in sorted(tests)],"final_acceptance":"held"})
lines=["# CSX retained primary evidence","","All 42 original archives and the successful targeted performance retry are retained. The original unavailable-CPU record is superseded, not deleted. Scoped technical results and remaining analytical obligations are distinct.","","| Artifact | Recorded status | Raw result | Original archive |","|---:|---|---|---|"]
for e in entries:
    aid=e["artifact_id"]
    lines.append(f"| {aid} | {e['original_status']} | [record](Executions/{aid}/results.json) | [ZIP](Archives/github-actions-artifact-{aid}.zip) |")
lines.extend(["","## Test identifiers",""]+["- ["+key+"](Tests/"+key+".json)" for key in sorted(tests)])
(R/"README.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
manifest=ROOT/"SHA256SUMS"
manifest.write_text("".join(f"{sha(p.read_bytes())}  {p.relative_to(ROOT).as_posix()}\n" for p in sorted(ROOT.rglob("*")) if p.is_file() and p!=manifest),encoding="utf-8")
print(json.dumps({"archives":len(entries),"manifest_checks":sum(x["internal_manifest_entries_verified"] for x in entries),"test_ids":len(tests)}))
