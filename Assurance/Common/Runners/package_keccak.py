"""Validate and package the accepted QSA-01 Keccak-family campaigns."""
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile

from package_evidence import ROOT, sha, validate_directory


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", path]))


def numbered(component, discipline, count):
    return {f"QSC-{component}-{discipline}-{n:03d}" for n in range(1, count + 1)}


def load_campaign(item, component, source, work, package):
    aid, rid = item["artifact_id"], item["run_id"]
    label = component["component"] + "/" + item["discipline"]
    repository = os.environ["GITHUB_REPOSITORY"]
    meta = api(f"repos/{repository}/actions/artifacts/{aid}")
    require(not meta["expired"] and meta["digest"] == "sha256:" + item["artifact_sha256"], label + ": artifact metadata")
    require(meta["workflow_run"]["id"] == rid, label + ": artifact run")
    run = api(f"repos/{repository}/actions/runs/{rid}")
    require(run["status"] == "completed", label + ": incomplete run")
    # A successful CBMC job may share a run with a superseded BINSEC job.
    # Acceptance depends on the selected artifact and its own result records.
    commit = run["head_sha"]
    archive = work / f"{aid}.zip"
    with archive.open("wb") as stream:
        subprocess.run(["gh", "api", f"repos/{repository}/actions/artifacts/{aid}/zip"], stdout=stream, check=True)
    require(sha(archive) == item["artifact_sha256"], label + ": ZIP digest")
    folder = package / "campaigns" / label
    folder.mkdir(parents=True)
    with zipfile.ZipFile(archive) as z:
        seen = set()
        for member in z.infolist():
            target = (folder / member.filename).resolve()
            require(target.is_relative_to(folder.resolve()) and target not in seen, label + ": archive path")
            seen.add(target)
            require((member.external_attr >> 16) & 0o170000 != 0o120000, label + ": symlink")
        z.extractall(folder)
    records = []
    locations = []
    for checksum in sorted(folder.rglob("SHA256SUMS")):
        record = validate_directory(checksum.parent, source, rid)
        if record is None:
            continue
        require(record.get("assurance_commit") == commit, label + ": assurance commit mismatch")
        records.append(record)
        locations.append(str((checksum.parent / "results.json").relative_to(package)))
        for name, digest in record.get("source_sha256", {}).items():
            require(Path(name).name == name, label + ": source name")
            require(hashlib.sha256(git("show", source + ":Source/QSC/" + name)).hexdigest() == digest, label + ": source digest " + name)
    require(records, label + ": missing primary records")
    # Retain original ZIP in addition to extracted evidence so external archive
    # identity remains verifiable without access to the Actions retention service.
    shutil.move(archive, folder / "original-artifact.zip")
    # Preserve exact accepted campaign reproduction inputs from its actual commit.
    repro = package / "reproduction" / commit
    if not repro.exists():
        repro.mkdir(parents=True)
        candidates = git("ls-tree", "-r", "--name-only", commit, "Assurance", ".github/workflows").decode().splitlines()
        selected = [p for p in candidates if
                    p.startswith("Assurance/Common/Runners/") or
                    p.startswith("Assurance/Common/Toolchain/") or
                    (p.startswith("Assurance/Components/") and
                     ("/Harness/" in p or "/References/" in p or Path(p).name in ("profile.json", "analysis.json", "timing.json", "formal.json"))) or
                    (p.startswith(".github/workflows/assurance-") and "inspect" not in p)]
        for path in selected:
            target = repro / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(git("show", commit + ":" + path))
    return records, dict(item, assurance_commit=commit, workflow_path=run["path"], result_records=locations, integrity="verified")


def accept(component, records, item):
    name = component["component"]
    discipline = item["discipline"]
    if discipline == "primary":
        functional = [r for r in records if r["status"] == "pass" and "runs" in r]
        require(len(functional) == 1, name + ": functional record")
        f = functional[0]
        require(len(f["runs"]) == 2 and {r["mode"] for r in f["runs"]} == {"release", "asan-ubsan"}, name + ": build modes")
        expected = numbered(name, "FUNC", component["groups_per_build"])
        for run in f["runs"]:
            require(run["status"] == "pass" and len(run["cases"]) == len(expected) and
                    {t["id"] for t in run["cases"]} == expected and
                    all(t["result"] == "pass" for t in run["cases"]), name + ": functional IDs")
        coverage = [r["stages"][f"QSC-{name}-COV-001"] for r in records if f"QSC-{name}-COV-001" in r.get("stages", {})]
        require(len(coverage) == 1 and coverage[0]["status"] == "executed", name + ": coverage record")
        funcs = coverage[0]["functions"]
        actual = {"functions_hit":sum(f["status"]=="executed" for f in funcs), "functions_total":len(funcs)}
        actual.update({k:sum(f[k] for f in funcs) for k in ("lines_hit","lines_total","branches_hit","branches_total")})
        require(actual == component["coverage"], name + ": coverage totals")
        return {"functional_ids":sorted(expected), "coverage":actual, "coverage_functions":funcs,
                "builds":[{"mode":r["mode"],"binary_sha256":r["binary_sha256"]} for r in f["runs"]]}
    if discipline == "static":
        require(any(r.get("stages", {}).get("QSC-SHA3-STATIC-001", {}).get("status") == "executed_no_diagnostics" for r in records), name + ": static analysis")
        return {"static_status":"executed_no_diagnostics", "stages":[r["stages"] for r in records if "stages" in r]}
    if discipline == "timing":
        selected = [r for r in records if r["status"]=="screening_completed" and r.get("controls_qualified")]
        require(len(selected)==1, name + ": timing record")
        r = selected[0]
        expected = numbered(name, "TIMING", component["registered_timing_targets"])
        targets = [t for t in r["tests"] if "-CONTROL-" not in t["id"]]
        require(len(targets)==len(expected) and {t["id"] for t in targets}==expected, name + ": timing IDs")
        require(all(t["status"]=="no_timing_difference_detected" and not t["leakage_detected"] and
                    math.isfinite(t["maximum_test_absolute_t"]) and t["maximum_test_absolute_t"]<10 and
                    sum(t["raw_class_counts"])==999780 for t in targets), name + ": timing acceptance")
        return {"tests":r["tests"],"binary_inventory":r["binary_inventory"],"measurement_policy":r.get("measurement_policy",{}),
                "timing_binary_sha256":r.get("timing_binary_sha256")}
    require(discipline=="cbmc" or discipline.startswith("binsec"), name + ": discipline")
    engine = "cbmc" if discipline=="cbmc" else "binsec"
    selected = [r for r in records if r.get("engine")==engine and r.get("controls_qualified") and r["status"] in ("verified","selected_verified")]
    require(len(selected)==1, name + ": formal record")
    r=selected[0]
    tests=r["tests"]
    controls=[t for t in tests if "-CONTROL-" in t["id"]]
    targets=[t for t in tests if "-CONTROL-" not in t["id"]]
    expected=numbered(name,"CBMC",component["registered_cbmc_targets"]) if engine=="cbmc" else set(item["targets"])
    require(len(controls)==2 and all(t["status"]=="control_qualified" for t in controls), name + ": formal controls")
    require(len(targets)==len(expected) and {t["id"] for t in targets}==expected and all(t["status"]=="verified" for t in targets),name + ": formal targets")
    if engine=="binsec":
        require(all(t["tool_status"]=="secure" for t in targets), name + ": binary status")
    else:
        require(all(t["failed_properties"]==0 and t["successful_properties"]==t["property_count"] for t in targets),name + ": C-model properties")
    return {"engine":engine,"tests":tests,"verified_ids":sorted(expected),"verification_scope":r.get("verification_scope"),
            "binary_sha256":r.get("binary_sha256"),"runtime_dispatch":r.get("runtime_dispatch"),"x86_64_abi":r.get("x86_64_abi")}


def main():
    manifest_path=Path(sys.argv[1]).resolve()
    work=Path(sys.argv[2]).resolve()
    work.mkdir(parents=True,exist_ok=False)
    package=work/"qsa01e-keccak-evidence"
    package.mkdir()
    manifest=json.loads(manifest_path.read_text())
    source=manifest["source_commit"]
    changed=git("diff","--name-only",source,"HEAD").decode().splitlines()
    require(all(p.startswith("Assurance/") or p.startswith(".github/workflows/assurance-") for p in changed),"Protected repository content changed")
    shutil.copytree(manifest_path.parent,package/"summary")
    shutil.copytree(ROOT/"Assurance/Common/Toolchain",package/"toolchain")
    results=[]
    totals={"functional_case_executions":0,"named_groups_per_build":0,"timing_targets":0,"cbmc_targets":0,"binsec_targets":0}
    for component in manifest["components"]:
        name=component["component"]
        accepted=[]
        binary_ids=set()
        for item in component["campaigns"]:
            print("Validating", name, item["discipline"],item["artifact_id"],flush=True)
            records,identity=load_campaign(item,component,source,work,package)
            result=accept(component,records,item)
            if item["discipline"].startswith("binsec"):
                ids=set(result["verified_ids"])
                require(not binary_ids.intersection(ids),name+": duplicated binary targets")
                binary_ids.update(ids)
            accepted.append(dict(identity,result=result))
        require(binary_ids==numbered(name,"CT",component["registered_binsec_targets"]),name+": binary union")
        result=dict(component,campaigns=accepted,status="accepted")
        results.append(result)
        totals["functional_case_executions"]+=component["cases_per_build"]*2
        totals["named_groups_per_build"]+=component["groups_per_build"]
        for field in ("timing","cbmc","binsec"):
            totals[field+"_targets"]+=component["registered_"+field+"_targets"]
    index={"schema_version":"1.0","qualification":"QSA-01E","source_commit":source,"assurance_commit":os.getenv("GITHUB_SHA"),
           "workflow_run_id":os.getenv("GITHUB_RUN_ID"),"status":"accepted","publication_status":"approval_pending",
           "configuration":manifest["configuration"],"totals":totals,"components":results}
    (package/"archive-index.json").write_text(json.dumps(index,indent=2)+"\n")
    claims=[]
    for comp in results:
        for campaign in comp["campaigns"]:
            claims.append({"id":"QSA-"+comp["qualification"].split("-")[-1]+"-"+campaign["discipline"].upper(),
                           "component":comp["component"],"source_commit":source,"property":campaign["discipline"],
                           "scope":comp["scope"],"result":"accepted","run_id":campaign["run_id"],
                           "artifact_id":campaign["artifact_id"],"records":campaign["result_records"]})
    (package/"claims.json").write_text(json.dumps({"schema_version":"1.0","claims":claims},indent=2)+"\n")
    with (package/"SHA256SUMS").open("w") as stream:
        for p in sorted(package.rglob("*")):
            if p.is_file() and p.name!="SHA256SUMS":
                stream.write(f"{sha(p)}  {p.relative_to(package).as_posix()}\n")
    output=work/"qsa01e-keccak-evidence.tar.gz"
    with tarfile.open(output,"w:gz") as tar:
        tar.add(package,arcname=package.name)
    (work/(output.name+".sha256")).write_text(sha(output)+"  "+output.name+"\n")
    (work/"archive-index.json").write_text(json.dumps(index,indent=2)+"\n")
    print(json.dumps({"status":"accepted","totals":totals,"campaign_archives":sum(len(c["campaigns"]) for c in results),"archive_sha256":sha(output),"archive_bytes":output.stat().st_size},indent=2))


if __name__=="__main__":
    main()
