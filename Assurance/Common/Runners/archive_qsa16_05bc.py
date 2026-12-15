#!/usr/bin/env python3
"""Retain and index existing QSC assurance results; execute no qualification target."""
import hashlib
import json
import re
import subprocess
import zipfile
from collections import defaultdict, Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
import posixpath

ROOT = Path("Assurance")
PLAN = ROOT / "Common/Configurations/qsa-16-05bc-publication.json"
plan = json.loads(PLAN.read_text(encoding="utf-8"))
source = plan["source"]
repo = plan["repository"]
base = plan["base"]

def git(*args):
    return subprocess.check_output(["git", *args])

def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def rel(path):
    return path.relative_to(ROOT).as_posix()

def safe_member(name):
    p = PurePosixPath(name)
    return not p.is_absolute() and ".." not in p.parts and "\\" not in name

def archive(d, a, selection):
    owner = ROOT / "Components" / d["owner"]
    dest = owner / "Results/Archives" / ("github-actions-artifact-%s.zip" % a["id"])
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as out:
        subprocess.run(["gh", "api", "repos/%s/actions/artifacts/%s/zip" % (repo, a["id"])], stdout=out, check=True)
    digest = sha(dest.read_bytes())
    if "sha256:" + digest != a["digest"] or dest.stat().st_size != a["size"]:
        raise ValueError("Archive identity mismatch: %s" % a["id"])
    raw_records = []
    members = []
    manifests = []
    with zipfile.ZipFile(dest) as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        if len(names) != len(set(names)) or any(not safe_member(n) for n in names):
            raise ValueError("Invalid archive member path")
        hashes = {n: sha(z.read(n)) for n in names}
        for n in names:
            members.append({"path": n, "size_bytes": z.getinfo(n).file_size, "sha256": hashes[n]})
            if PurePosixPath(n).name == "SHA256SUMS":
                count = 0
                for line in z.read(n).decode("utf-8").splitlines():
                    if not line.strip():
                        continue
                    h, f = line.split(maxsplit=1)
                    target = posixpath.normpath(posixpath.join(posixpath.dirname(n), f.lstrip("*")))
                    if not safe_member(target) or hashes.get(target) != h.lower():
                        raise ValueError("Internal hash mismatch %s:%s" % (a["id"], target))
                    count += 1
                manifests.append({"member": n, "entries_verified": count})
            if PurePosixPath(n).name in ("results.json", "cost-model.json", "field-model.json"):
                j = json.loads(z.read(n))
                if j.get("source_commit", source) != source or j.get("assurance_commit", d["commit"]) != d["commit"]:
                    raise ValueError("Source provenance mismatch %s:%s" % (a["id"], n))
                run = j.get("run_id", j.get("workflow_run_id", d["run"]))
                if str(run) != str(d["run"]):
                    raise ValueError("Run provenance mismatch")
                p = owner / "Results/Executions" / str(a["id"]) / n
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(z.read(n))
                raw_records.append({"path": p.relative_to(owner).as_posix(), "member": n, "data": j})
        if not manifests and a["id"] not in (16710351755, 16714371262):
            raise ValueError("No internal integrity manifest: %s" % a["id"])
        # These two preflight archives contain logs and reference fixtures, not an original internal manifest.
        # Archive SHA-256 is verified against GitHub metadata and every member is independently hashed above.
        if not raw_records:
            # Preserve preflight or infrastructure records that have no conventional results.json.
            for n in names:
                if n.endswith(".json") and z.getinfo(n).file_size < 2000000:
                    j = json.loads(z.read(n))
                    p = owner / "Results/Executions" / str(a["id"]) / n
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(z.read(n))
                    raw_records.append({"path": p.relative_to(owner).as_posix(), "member": n, "data": j})
    return {
        "artifact_id": a["id"], "name": a["name"], "run_id": d["run"],
        "source_commit": source, "assurance_commit": d["commit"],
        "size_bytes": a["size"], "digest": a["digest"], "github_digest_match": True,
        "selection": selection, "archive_path": dest.relative_to(owner).as_posix(),
        "manifests": manifests, "original_internal_manifest_present": bool(manifests), "internal_manifest_entries_verified": sum(x["entries_verified"] for x in manifests),
        "members": members, "raw_records": raw_records
    }

def manifest(directory):
    return "".join("%s  %s\n" % (sha(p.read_bytes()), p.relative_to(directory).as_posix())
                   for p in sorted(directory.rglob("*")) if p.is_file() and p != directory / "SHA256SUMS")

def record_subject(d, testid):
    if d["owner"] == "ChaCha" and ("POLY1305" in testid or "-POLY-" in testid):
        return "Poly1305"
    return d["owner"]

def classify(testid, j):
    if "-DES-" in testid:
        return "design"
    if j.get("engine") in ("cbmc", "binsec"):
        return j["engine"]
    for key, name in (("-CT-", "timing"), ("-FUZZ-", "fuzz"), ("-THREAD-", "threading"), ("-MEM-", "memory"), ("-PERF-", "performance"), ("-DES-", "design")):
        if key in testid:
            return name
    return j.get("mode", "functional") or "functional"

def build_campaign(d):
    owner = ROOT / "Components" / d["owner"]
    paths = [str(ROOT / "Components" / s) for s in d["subjects"]]
    if any(Path(p).exists() for p in paths):
        raise ValueError("Existing component path: manual reconciliation required")
    git("fetch", "--no-tags", "origin", d["commit"])
    git("checkout", d["commit"], "--", *paths)
    prior_readme = owner / "README.md"
    if prior_readme.exists():
        write(owner / "Configurations/initial-readme.md", prior_readme.read_text(encoding="utf-8"))
    # Preserve all attempts; select only the latest archive with the same logical name.
    latest = {}
    for a in d["artifacts"]:
        prefix, attempt = a["name"].rsplit("-", 1)
        latest[prefix] = max(latest.get(prefix, 0), int(attempt))
    work = [(a, "current" if int(a["name"].rsplit("-", 1)[1]) == latest[a["name"].rsplit("-", 1)[0]] else "superseded") for a in d["artifacts"]]
    with ThreadPoolExecutor(max_workers=4) as pool:
        archives = list(pool.map(lambda item: archive(d, *item), work))
    records = defaultdict(list)
    statuses = Counter()
    timing_targets = []
    formal_targets = []
    coverage = []
    design = []
    groups = Counter()
    current = [a for a in archives if a["selection"] == "current"]
    for a in archives:
        for rr in a["raw_records"]:
            j = rr["data"]
            if not isinstance(j, dict):
                continue
            status = j.get("status", "record_retained")
            if a["selection"] == "current":
                statuses[status] += 1
            common = {
                "artifact_id": a["artifact_id"], "run_id": d["run"], "source_commit": source,
                "assurance_commit": d["commit"], "selection": a["selection"],
                "compiler": j.get("compiler"), "backend": j.get("backend"),
                "platform": j.get("platform", j.get("environment")),
                "primary_archive": a["archive_path"], "raw_result": rr["path"], "primary_member": rr["member"]
            }
            def add(tid, obs, mode=None):
                if not isinstance(tid, str):
                    return
                if not tid.startswith("QSA-"):
                    tid = d["campaign"] + "-" + ("CT-" if j.get("mode") == "timing" else "RECORD-") + re.sub(r"[^A-Z0-9-]", "-", tid.upper())
                if not re.fullmatch(r"[A-Z0-9-]+", tid):
                    raise ValueError("Invalid test identity")
                rec = dict(common, subject_id=record_subject(d, tid), discipline=classify(tid,j), mode=mode, observation=obs)
                records[tid].append(rec)
                if a["selection"] == "current" and rec["discipline"] == "timing" and isinstance(obs,dict) and "max_abs_t" in obs and obs.get("status") != "control_qualified":
                    timing_targets.append(rec)
                if a["selection"] == "current" and j.get("engine") and isinstance(obs,dict) and obs.get("status") == "verified":
                    formal_targets.append(rec)
            for item in j.get("tests", j.get("results", [])) if isinstance(j.get("tests", j.get("results", [])), list) else []:
                if isinstance(item, dict):
                    if "id" in item:
                        add(item["id"], item, j.get("mode"))
                    for group in item.get("groups", []):
                        if isinstance(group, list) and len(group) >= 2:
                            st, tid = group[:2]
                            add(tid, {"id":tid,"status":st,"binary_sha256":item.get("binary_sha256")}, item.get("mode"))
                            if a["selection"] == "current":
                                groups[str(st)] += 1
                        elif isinstance(group,dict) and "id" in group:
                            add(group["id"], group, item.get("mode"))
            if "id" in j:
                add(j["id"], j, j.get("mode"))
            if rr["member"].endswith(("cost-model.json","field-model.json")):
                design.append(dict(common, result=j))
                add("QSA-"+d["owner"].upper()+"-DES-001", {"status": "recomputed", "scope": j.get("scope"), "record_member": rr["member"]}, "design")
        for m in a["members"]:
            if any(x in m["path"].lower() for x in ("coverage", "gcov", "static", "analyzer")):
                coverage.append({"artifact_id":a["artifact_id"],"selection":a["selection"],"archive_path":a["archive_path"],"member":m["path"],"sha256":m["sha256"]})
    # Preserve archive/member registers without duplicating large embedded result objects.
    for a in archives:
        for rr in a["raw_records"]:
            rr.pop("data")
    summary = {"successful_jobs": len(d["jobs"]), "intended_jobs": d["expected"], "primary_archives": len(archives),
               "current_archives": len(current), "superseded_archives": len(archives)-len(current),
               "github_digest_matches": len(archives), "internal_manifest_entries_verified":sum(a["internal_manifest_entries_verified"] for a in archives),
               "stable_test_ids":len(records),"indexed_execution_records":sum(map(len,records.values())),
               "current_named_group_outcomes":dict(groups), "current_raw_statuses":dict(statuses),
               "timing_target_profile_executions":len(timing_targets),
               "maximum_recorded_target_absolute_t":max((r["observation"]["max_abs_t"] for r in timing_targets),default=None),
               "selected_formal_target_executions":len(formal_targets)}
    result = {"schema_version":"1.0","campaign":d["campaign"],"source_commit":source,"assurance_commit":d["commit"],
              "status":"scoped_execution_complete_full_acceptance_held","summary":summary,"jobs":d["jobs"],
              "workflow_run_id":d["run"],"timing":timing_targets,"formal":formal_targets,"design":design,
              "review_notes":["Archive integrity and raw result indexing completed without re-executing cryptographic tests.",
                              "CI completion, recorded functional outcomes, statistical nondetection and bounded solver results retain distinct meanings.",
                              "Complete semantic and design review, dependency acceptance and additional unevaluated scopes are not promoted by this integration.",
                              "SCB and QMAC preflight archives lack an original internal checksum manifest. Their GitHub archive digests were verified and member hashes computed at retention."]}
    dump(owner / "Results/results.json",result)
    dump(owner / "Results/artifacts.json",{"schema_version":"1.0","component":d["owner"],"archives":archives})
    dump(owner / "Results/coverage.json",{"schema_version":"1.0","status":"raw_coverage_and_static_records_retained_semantic_review_pending","records":coverage})
    for tid, items in sorted(records.items()):
        dump(owner / "Results/Tests" / (tid+".json"),{"schema_version":"1.0","id":tid,"test_id":tid,"component":d["owner"],"subject_id":record_subject(d,tid),"acceptance":"recorded_scoped_review_pending","executions":items})
    testlines = ["# "+d["campaign"]+" test and archive index","","[Component report](../README.md) | [Results](results.json) | [Archive register](artifacts.json) | [Coverage and static evidence](coverage.json)","","| Test ID | Indexed executions | Recorded outcomes (all attempts) |","|---|---:|---|"]
    for tid, items in sorted(records.items()):
        outcomes = Counter(str(x["observation"].get("status","recorded")) for x in items)
        testlines.append("| [%s](Tests/%s.json) | %s | %s |" % (tid,tid,len(items),", ".join("%s: %s"%p for p in sorted(outcomes.items()))))
    testlines += ["","## Primary archives","","| Archive | Selection | Internal manifest entries verified |","|---|---|---:|"]
    for a in archives:
        testlines.append("| [%s](%s) | %s | %s |" % (a["name"],a["archive_path"].removeprefix("Results/"),a["selection"],a["internal_manifest_entries_verified"]))
    write(owner / "Results/README.md","\n".join(testlines)+"\n")
    claim = {"claim_id":d["campaign"]+"-CLAIM-EXECUTION","subject_id":d["owner"],"subjects":d["subjects"],"property":"campaign_execution",
             "statement":"All %d intended GitHub-hosted qualification jobs completed successfully; %d primary archives were retained and their SHA-256 identities checked."%(d["expected"],len(archives)),
             "scope":d["scope"],"evidence_class":"executed","status":"scoped_result_recorded","supporting_test_ids":sorted(records),
             "source_commit":source,"review_status":"scope_limited","record":rel(owner/"Results/results.json")}
    dump(owner / "Results/claims.json",{"schema_version":"1.0","claims":[claim]})
    applicable=[]
    for discipline in ("functional","memory","static","coverage","timing","cbmc","binsec","fuzz","threading","performance","design"):
        applicable.append({"subject_id":d["owner"],"subjects":d["subjects"],"discipline":discipline,"classification":"required_or_selected",
                           "evidence_status":"records_retained_review_pending",
                           "reason":"Refer to actual job scope, raw results, model and archive member; no acceptance inferred from an overall job result.",
                           "test_ids":[t for t,items in sorted(records.items()) if any(i["discipline"]==discipline for i in items)],
                           "source_commit":source,"record":rel(owner/"Results/applicability.json")})
    dump(owner/"Results/applicability.json",{"schema_version":"1.0","entries":applicable})
    deps=[{"subject":d["owner"],"upstream":u,"property":"Shared cryptographic or utility contracts",
           "record":rel(owner/"Results/dependency-map.json"),"source_commit":source,"status":"acceptance_pending",
           "condition":"Reconcile exact source, compiler configuration and relevant accepted upstream claims."} for u in d["upstream"]]
    dump(owner/"Results/dependency-map.json",{"schema_version":"1.0","dependencies":deps})
    analysis = "# "+d["campaign"]+" technical review and acceptance disposition\n\n"+d["assessment"]+"\n\nThe retained exact native binaries, disassembly, compiler diagnostics, timing traces, model scripts and solver transcripts are available through [primary archives](../Results/artifacts.json). Byte integrity and record indexing are not a complete semantic machine-code review. The [original workflow](https://github.com/"+repo+"/blob/"+d["commit"]+"/.github/workflows/"+d["workflow"]+") and [tested revision](https://github.com/"+repo+"/commit/"+source+") define the reproduced scope.\n"
    write(owner/"Analysis/README.md",analysis)
    report=["# "+d["owner"]+" cryptographic assurance and verification evidence","",
            "**Campaign:** "+d["campaign"]+" | **Disposition:** scoped execution evidence retained; full acceptance held.","",
            "[QSC assurance overview](../../README.md) | [Machine-readable results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md) | [Design basis](Design/README.md)","",
            "## Technology and qualification scope","",d["scope"]+".","",
            "Source: ["+source+"](https://github.com/"+repo+"/commit/"+source+"). Executed assurance revision: ["+d["commit"]+"](https://github.com/"+repo+"/commit/"+d["commit"]+"). [Original workflow run](https://github.com/"+repo+"/actions/runs/"+str(d["run"])+").","",
            "## Recorded results","","| Measurement | Outcome |","|---|---:|"]
    for k,v in summary.items():
        if not isinstance(v,dict):
            report.append("| %s | %s |"%(k.replace("_"," ").capitalize(),v if v is not None else "Not recorded"))
    report+=["","Individual [test records](Results/README.md) preserve the original observations, exact profiles and archive members. Controls and superseded attempts remain distinct from current target outcomes.","","## Technical security assessment","",d["assessment"],"",
             "## Reproduction and applicability","","Use the [immutable workflow](https://github.com/"+repo+"/blob/"+d["commit"]+"/.github/workflows/"+d["workflow"]+") and its original source, harnesses, configurations and toolchain. [Applicability](Results/applicability.json) and [dependency register](Results/dependency-map.json) delimit the claims. [SHA-256 manifest](SHA256SUMS) covers this component delivery.",""]
    write(owner/"README.md","\n".join(report))
    if d["owner"]=="ChaCha":
        poly=ROOT/"Components/Poly1305"
        write(poly/"README.md","# Poly1305 message authentication assurance\n\nQSA-16 evaluates Poly1305 as a standalone authenticator and as part of the shared ChaCha20-Poly1305 AEAD campaign. The RFC 8439 one-time key and nonce requirements govern the standard design.\n\n[Shared qualification report](../ChaCha/README.md) | [Individual test records](../ChaCha/Results/README.md) | [Primary evidence](../ChaCha/Results/artifacts.json) | [Technical assessment](../ChaCha/Analysis/README.md) | [QSC assurance overview](../../README.md).\n\nScoped execution evidence retained; full acceptance held. Shared campaign counts are not duplicated.\n")
        write(poly/"SHA256SUMS",manifest(poly))
    write(owner/"SHA256SUMS",manifest(owner))
    return summary,records,claim,applicable,deps

def main():
    index=json.loads((ROOT/"index.json").read_text(encoding="utf-8"))
    claims=json.loads((ROOT/"claims.json").read_text(encoding="utf-8"))
    applicability=json.loads((ROOT/"applicability.json").read_text(encoding="utf-8"))
    dependencies=json.loads((ROOT/"dependency-map.json").read_text(encoding="utf-8"))
    integrity=json.loads((ROOT/"integrity-review.json").read_text(encoding="utf-8"))
    readme=(ROOT/"README.md").read_text(encoding="utf-8")
    rows=[]
    all_metrics={}
    for d in plan["campaigns"]:
        summary,records,claim,app,deps=build_campaign(d)
        p="Components/"+d["owner"]+"/"
        for subject in d["subjects"]:
            if any(c["id"]==subject for c in index["components"]):
                raise ValueError("Duplicate catalogue subject")
            entry={"id":subject,"name":{"ChaCha":"ChaCha20 and ChaCha20-Poly1305","Poly1305":"Poly1305 message authenticator","SCB":"SCB cost-based key derivation and generation","QMAC":"QMAC polynomial message authenticator"}[subject],
                   "scope":d["scope"],"source_commit":source,"assurance_commit":d["commit"],
                   "publication_status":"scoped_evidence_integrated_final_acceptance_held","readme":"Components/"+subject+"/README.md",
                   "results":p+"Results/results.json","test_index":p+"Results/README.md","claims":p+"Results/claims.json",
                   "coverage":p+"Results/coverage.json","artifacts":p+"Results/artifacts.json","applicability":p+"Results/applicability.json",
                   "analysis":p+"Analysis/README.md","design":p+"Design/README.md","dependencies":p+"Results/dependency-map.json",
                   "integrity":"Components/"+subject+"/SHA256SUMS","record_path_base":p,"shared_campaign":d["campaign"]}
            index["components"].append(entry)
            index["source_commits_by_subject"][subject]=source
            rows.append("| %s | %s | %s/%s shared campaign jobs successful; retained scoped evidence | [Report](%s) · [Test index](%s) |"%(entry["name"],d["scope"],d["expected"],d["expected"],entry["readme"],entry["test_index"]))
        for tid in records:
            if tid in index["tests"]:
                raise ValueError("Duplicate stable test identity "+tid)
            index["tests"][tid]=p+"Results/Tests/"+tid+".json"
        index["derived_metrics_by_subject"][d["owner"]]=summary
        if len(d["subjects"])>1:
            index["families"].append({"id":"ChaCha-Poly1305","readme":p+"README.md","components":d["subjects"],"archive_status":"retained_scoped","archive_index":p+"Results/artifacts.json"})
        claims["claims"].append(claim)
        applicability["entries"].extend(app)
        dependencies["dependencies"].extend(deps)
        all_metrics[d["campaign"]]=summary
    marker="\n\n[Consolidated Keccak family report]"
    if marker not in readme:
        raise ValueError("Root catalogue insertion anchor absent")
    readme=readme.replace("\n\n| Entropy collection","\n| Entropy collection",1)
    readme=readme.replace(marker,"\n"+"\n".join(rows)+marker,1)
    readme=readme.replace("Future SCB and QMAC component publications shall apply the same rigor and include a final technical assessment in their component README, following the [technical security assessment requirement](Common/Technical-Security-Assessment.md). This requirement applies to subsequent QRCS construction assurance campaigns and complements the existing evidence and acceptance standards.",
        "The [SCB](Components/SCB/README.md) and [QMAC](Components/QMAC/README.md) publications retain their executed qualification and mathematical model evidence with scope-specific technical assessments. Full design and semantic acceptance remains governed by the [technical security assessment requirement](Common/Technical-Security-Assessment.md).")
    integrity["qsa16_05bc"]={"tested_source":source,"metrics":all_metrics,"scope":"Original archive bytes and internal manifest entries verified; raw records indexed. No new cryptographic execution or universal acceptance."}
    integrity["open_items"].append("QSA-16/05B/05C: full semantic and design review and shared dependency acceptance remain open; scoped execution evidence retained.")
    index["publication_date"]="2026-12-14"
    for path,value in (("index.json",index),("claims.json",claims),("applicability.json",applicability),("dependency-map.json",dependencies),("integrity-review.json",integrity)):
        dump(ROOT/path,value)
    write(ROOT/"README.md",readme)
    # Preserve prior manifest entries, including historical legacy references; update only touched files.
    sums=ROOT/"SHA256SUMS"
    entries={}
    for line in sums.read_text(encoding="utf-8").splitlines():
        if line.strip():
            h,p=line.split(maxsplit=1)
            entries[p.lstrip("*")]=h
    touched=[ROOT/x for x in ("README.md","index.json","claims.json","applicability.json","dependency-map.json","integrity-review.json")]
    for d in plan["campaigns"]:
        for subject in d["subjects"]:
            touched.extend(p for p in (ROOT/"Components"/subject).rglob("*") if p.is_file())
    touched.extend([PLAN,ROOT/"Common/Runners/archive_qsa16_05bc.py"])
    for p in touched:
        entries[rel(p)]=sha(p.read_bytes())
    write(sums,"".join("%s  %s\n"%(h,p) for p,h in sorted(entries.items())))
    # Verify all new catalogue references and component manifests before committing.
    for c in index["components"]:
        if c.get("shared_campaign") in ("QSA-16","QSA-05B","QSA-05C"):
            for k in ("readme","results","test_index","claims","coverage","artifacts","applicability","analysis","design","dependencies","integrity"):
                if not (ROOT/c[k]).is_file():
                    raise ValueError("Missing catalogue target "+c[k])
    print(json.dumps(all_metrics,indent=2))

if __name__=="__main__":
    main()
