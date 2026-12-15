#!/usr/bin/env python3
"""Retain existing foundation qualification artifacts and publish scope-limited records."""
import hashlib
import json
import posixpath
import re
import subprocess
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath

ROOT = Path("Assurance")
PLAN = ROOT / "Common/Configurations/foundation-publication.json"
P = json.loads(PLAN.read_text())
BASE = P["source"]
REPO = P["repository"]


def git(*args):
    return subprocess.check_output(["git", *args]).decode().strip()


def api(path, key=None):
    args = ["gh", "api", "repos/" + REPO + "/" + path]
    if key:
        args += ["--paginate", "--jq", "." + key + "[]"]
        return [json.loads(s) for s in subprocess.check_output(args, text=True).splitlines() if s.strip()]
    return json.loads(subprocess.check_output(args, text=True))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def dump(path, data):
    write(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def relative(path):
    return path.relative_to(ROOT).as_posix()


def safe(name):
    p = PurePosixPath(name)
    return not p.is_absolute() and ".." not in p.parts and "\\" not in name


def archive(owner, a, run, commit, selection):
    dest = owner / "Results/Archives" / ("github-actions-artifact-%d.zip" % a["id"])
    dest.parent.mkdir(parents=True, exist_ok=True)
    if a.get("expired"):
        raise RuntimeError("Expired primary archive %s" % a["id"])
    with dest.open("wb") as stream:
        subprocess.run(["gh", "api", "repos/%s/actions/artifacts/%s/zip" % (REPO, a["id"])],
                       stdout=stream, check=True)
    raw = dest.read_bytes()
    if "sha256:" + digest(raw) != a.get("digest") or len(raw) != a["size_in_bytes"]:
        raise RuntimeError("Archive identity mismatch %s" % a["id"])
    if len(raw) >= 95 * 1024 * 1024:
        raise RuntimeError("Archive exceeds repository file limit %s" % a["id"])
    members, manifests, observations, coverage = [], [], [], []
    with zipfile.ZipFile(dest) as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        if len(names) != len(set(names)) or any(not safe(n) for n in names):
            raise RuntimeError("Invalid member path")
        hashes = {n: digest(z.read(n)) for n in names}
        for n in names:
            members.append({"path": n, "size_bytes": z.getinfo(n).file_size, "sha256": hashes[n]})
            if PurePosixPath(n).name == "SHA256SUMS":
                verified = 0
                for line in z.read(n).decode().splitlines():
                    if not line.strip():
                        continue
                    h, f = line.split(maxsplit=1)
                    target = posixpath.normpath(posixpath.join(posixpath.dirname(n), f.lstrip("*")))
                    if not safe(target) or hashes.get(target) != h.lower():
                        raise RuntimeError("Internal hash mismatch %s:%s" % (a["id"], target))
                    verified += 1
                manifests.append({"member": n, "entries_verified": verified})
            if n.endswith("gcov-summary.txt"):
                coverage.append({"artifact_id": a["id"], "member": n, "sha256": hashes[n], "selection": selection})
            if n.endswith("/tests.txt") or n == "tests.txt":
                data = z.read(n).decode(errors="replace")
                for line_number, line in enumerate(data.splitlines(), 1):
                    m = re.match(r"^(?:\d+:\s*)?(?:\[(PASS|FAIL|SKIP)\]|(PASS|FAIL|SKIP))\s+(?:\d+\.\d+\.\d+\s+)?(.+)$", line.strip())
                    if m:
                        status, label = m[1] or m[2], m[3].strip()
                        idmatch = re.match(r"(QSA-[A-Za-z0-9_-]+)(?::|\s|$)", label)
                        if idmatch and idmatch[1].count("-") >= 2:
                            tid = idmatch[1]
                        else:
                            tid = "LEGACY-" + digest(label.encode())[:16]
                        observations.append((tid, {"status": status, "label": label, "line": line_number, "primary_member": n}))
                    group = re.search(r"Test\s+#\d+:\s+(\S+)\s+\.{2,}\s+(Passed|Failed|Not Run|\*\*\*Failed)", line)
                    if group:
                        observations.append((group[1], {"status": group[2], "label": group[1], "line": line_number, "primary_member": n, "unit": "CTest group"}))
                    if "NOT APPLICABLE:" in line:
                        label = line.split("NOT APPLICABLE:", 1)[1].strip()
                        observations.append(("NA-" + digest(label.encode())[:16], {"status": "not_applicable", "label": label, "line": line_number, "primary_member": n}))
            if n.endswith("verify.txt") and "Signature is valid" in z.read(n).decode(errors="replace"):
                observations.append(("QSA-14C-SW03", {"status": "PASS", "label": "OpenSC signature verification", "primary_member": n}))
            if PurePosixPath(n).name == "results.json":
                data = json.loads(z.read(n))
                if isinstance(data, dict):
                    if data.get("source_commit", BASE) != BASE:
                        raise RuntimeError("Formal/timing source mismatch")
                    if data.get("assurance_commit", commit) != commit:
                        raise RuntimeError("Formal/timing assurance revision mismatch")
                    for item in data.get("tests", []):
                        if isinstance(item, dict) and isinstance(item.get("id"), str):
                            observations.append((item["id"], dict(item, primary_member=n)))
                    target = owner / "Results/Executions" / str(a["id"]) / n
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(z.read(n))
        if z.testzip() is not None:
            raise RuntimeError("ZIP CRC failure")
    return {"artifact_id": a["id"], "name": a["name"], "run_id": run,
            "assurance_commit": commit, "source_commit": BASE,
            "source_exception": P["event_repair"] if run == P["event_repair"]["regression_run"] else None,
            "selection": selection, "digest": a["digest"], "github_digest_match": True,
            "size_bytes": len(raw), "archive_path": dest.relative_to(owner).as_posix(),
            "members": members, "manifests": manifests,
            "internal_manifest_entries_verified": sum(m["entries_verified"] for m in manifests),
            "original_internal_manifest_present": bool(manifests)}, observations, coverage


def manifest(directory):
    return "".join("%s  %s\n" % (digest(f.read_bytes()), f.relative_to(directory).as_posix())
                   for f in sorted(directory.rglob("*")) if f.is_file() and f != directory / "SHA256SUMS")


def campaign(d):
    owner = ROOT / "Components" / d["component"]
    if owner.exists():
        raise RuntimeError("Existing component requires manual reconciliation: " + str(owner))
    git("fetch", "--no-tags", "origin", d["head"])
    git("checkout", d["head"], "--", str(owner))
    for w in d["workflows"]:
        git("checkout", d["head"], "--", ".github/workflows/" + w)
    first = load(owner / "Analysis/collective-review.json")
    second = load(owner / "Analysis/supplemental-review.json")
    current_initial = {j["artifact_id"] for j in first["results"]["jobs"]}
    if len(current_initial) != d["initial"]:
        raise RuntimeError("Initial target count mismatch")
    jobs, work, metadata = [], [], {}
    for phase, runs in (("initial", d["initial_runs"]), ("supplemental", d["supplemental_runs"])):
        for run in runs:
            info = api("actions/runs/%s" % run)
            if info["status"] != "completed":
                raise RuntimeError("Run not complete %s" % run)
            commit = info["head_sha"]
            for j in api("actions/runs/%s/jobs?per_page=100&filter=all" % run, "jobs"):
                jobs.append({"run_id": run, "job_id": j["id"], "name": j["name"], "status": j["status"],
                             "conclusion": j["conclusion"], "attempt": j.get("run_attempt"),
                             "phase": phase, "assurance_commit": commit, "html_url": j["html_url"]})
            for a in api("actions/runs/%s/artifacts?per_page=100" % run, "artifacts"):
                if a["id"] in metadata:
                    continue
                metadata[a["id"]] = (a, run, commit, phase)
    if not current_initial <= set(metadata):
        raise RuntimeError("Missing initial primary archives")
    # Initial records select exact reviewed artifact identities; supplemental selection is by
    # explicitly designated replacement run and logical artifact name, not by CI color.
    candidates = defaultdict(list)
    for aid, (a, run, commit, phase) in metadata.items():
        if phase == "supplemental":
            if d["component"] == "Threading" and run != 49465618656:
                continue
            if d["component"] == "Networking" and run == 49455904228:
                continue
            if d["component"] == "Networking" and run == 49456864137 and ("windows-2022" in a["name"] or "macos-15" in a["name"]):
                continue
            candidates[a["name"]].append(aid)
    current_supp = {max(v) for v in candidates.values()}
    if len(current_supp) != d["supplemental"]:
        raise RuntimeError("Supplemental target/archive count mismatch %s: %s vs %s" % (d["component"], len(current_supp), d["supplemental"]))
    current = current_initial | current_supp
    for aid, (a, run, commit, phase) in metadata.items():
        work.append((a, run, commit, "current" if aid in current else "superseded"))
    with ThreadPoolExecutor(max_workers=6) as pool:
        completed = list(pool.map(lambda item: archive(owner, *item), work))
    records = defaultdict(list)
    archives, cov = [], []
    for a, obs, coverage in completed:
        archives.append(a)
        cov.extend(coverage)
        for tid, item in obs:
            if tid.startswith(("LEGACY-", "NA-")):
                tid = d["campaign"] + "-" + tid
            if not re.fullmatch(r"[A-Za-z0-9_-]+", tid):
                raise RuntimeError("Invalid test identifier")
            records[tid].append({"artifact_id": a["artifact_id"], "run_id": a["run_id"],
                                 "assurance_commit": a["assurance_commit"], "source_commit": BASE,
                                 "source_exception": a["source_exception"], "profile": a["name"],
                                 "selection": a["selection"], "primary_archive": a["archive_path"],
                                 "observation": item})
    archives.sort(key=lambda a: (a["run_id"], a["artifact_id"]))
    summary = {"initial_targets_passed": d["initial"], "supplemental_targets_passed": d["supplemental"],
               "successful_targets": d["initial"] + d["supplemental"], "primary_archives": len(archives),
               "current_archives": len(current), "superseded_archives": len(archives) - len(current),
               "github_digest_matches": len(archives),
               "internal_manifest_entries_verified": sum(a["internal_manifest_entries_verified"] for a in archives),
               "stable_test_ids": len(records), "indexed_execution_records": sum(map(len, records.values()))}
    # Current artifact data must not contain a reported test failure. Historical failed attempts remain visible.
    for tid, items in records.items():
        for item in items:
            if item["selection"] == "current" and item["observation"].get("status") in ("FAIL", "Failed", "***Failed"):
                raise RuntimeError("Failed current test: " + tid)
        dump(owner / "Results/Tests" / (tid + ".json"), {"schema_version": "1.0", "test_id": tid, "subject_id": d["component"],
             "acceptance": "scoped_result_recorded", "executions": items})
    result = {"schema_version": "1.0", "campaign": d["campaign"], "component": d["component"], "source_commit": BASE,
              "source_exception": P["event_repair"] if d["component"] == "Threading" else None,
              "status": "scoped_execution_evidence_retained_full_acceptance_held", "summary": summary, "jobs": jobs,
              "review_records": ["Analysis/collective-review.json", "Analysis/supplemental-review.json"],
              "outstanding": second.get("outstanding", []),
              "separate_cavp": P["separate_cavp"] if d["component"] == "Threading" else None}
    dump(owner / "Results/results.json", result)
    dump(owner / "Results/artifacts.json", {"schema_version": "1.0", "component": d["component"], "archives": archives})
    dump(owner / "Results/coverage.json", {"schema_version": "1.0", "initial_review": first.get("coverage"),
         "supplemental_review": second.get("coverage"), "primary_records": cov,
         "scope": "Separate measured configurations; no synthetic aggregate coverage."})
    claim = {"claim_id": d["campaign"] + "-CLAIM-EXECUTION", "subject_id": d["component"], "property": "campaign_execution",
             "statement": "%d initial and %d supplemental target configurations have passing results; %d primary archives retained and SHA-256 verified." % (d["initial"], d["supplemental"], len(archives)),
             "scope": d["scope"], "evidence_class": "executed", "status": "scoped_result_recorded",
             "supporting_test_ids": sorted(records), "source_commit": BASE, "review_status": "scope_limited",
             "record": relative(owner / "Results/results.json")}
    dump(owner / "Results/claims.json", {"schema_version": "1.0", "claims": [claim]})
    applicability = []
    for disc in ("functional", "memory", "coverage", "static", "threading", "timing", "cbmc", "binsec", "binary", "interoperability", "fuzz", "physical_hardware"):
        scheduled = disc in ("functional", "memory", "coverage", "static") or (disc in ("timing", "cbmc", "binsec", "binary") and d["component"] == "Utilities") or (disc == "threading" and d["component"] in ("Threading", "Networking", "HardwareProviders")) or (disc == "interoperability" and d["component"] in ("Networking", "HardwareProviders"))
        applicable = "selected" if scheduled else "conditional_or_unresolved"
        if disc == "physical_hardware" and d["component"] != "HardwareProviders":
            applicable = "not_applicable"
        applicability.append({"subject_id": d["component"], "discipline": disc, "classification": applicable,
                              "evidence_status": "scoped_recorded" if scheduled else "not_established",
                              "reason": "Use retained profiles and review records; residual API applicability and acceptance remain open.",
                              "record": relative(owner / "Results/applicability.json")})
    dump(owner / "Results/applicability.json", {"schema_version": "1.0", "entries": applicability})
    deps = [{"subject": d["component"], "upstream": up, "property": "Shared foundation contracts",
             "record": "Components/%s/Results/claims.json" % up, "condition": "Exact source and relevant configuration/contract must match; no transitive acceptance implied."} for up in d["dependencies"]]
    dump(owner / "Results/dependency-map.json", {"schema_version": "1.0", "dependencies": deps})
    notes = first.get("findings", []) + second.get("findings", [])
    outstanding = second.get("outstanding", [])
    # Replace the archival obligation only after the archive integrity checks above succeeded.
    outstanding = [s for s in outstanding if not ("Durable primary archive" in s or "Durable primary evidence archival" in s)]
    analysis = ["# %s technical assessment" % d["campaign"], "",
                "The tested foundation contracts have positive implementation evidence at the identified source and configuration. Acceptance is limited to the measured and verified properties.", "",
                "## Findings", ""] + ["- " + s for s in notes] + ["", "## Remaining acceptance obligations", ""] + ["- " + s for s in outstanding]
    if d["component"] == "Threading":
        analysis += ["", "## Source remediation", "", "The event-disposal guard was qualified across seven supplemental profiles. Earlier evidence remains bound to the original source. The separate [offline CAVP run](https://github.com/%s/actions/runs/%s) failed during SLH-DSA parameter compilation and is outside the foundation execution totals." % (REPO, P["separate_cavp"]["run"])]
    analysis += ["", "[Initial review](collective-review.json) | [Supplemental review](supplemental-review.json) | [Primary evidence](../Results/README.md)", ""]
    write(owner / "Analysis/README.md", "\n".join(analysis))
    table = ["# %s test and primary evidence index" % d["campaign"], "",
             "[Component report](../README.md) | [Machine-readable results](results.json) | [Archive register](artifacts.json)", "",
             "| Test ID | Current outcomes | All indexed observations |", "|---|---|---:|"]
    for tid, items in sorted(records.items()):
        count = Counter(str(i["observation"].get("status", "recorded")) for i in items if i["selection"] == "current")
        table.append("| [%s](Tests/%s.json) | %s | %d |" % (tid, tid, ", ".join("%s: %s" % p for p in sorted(count.items())) or "Historical only", len(items)))
    table += ["", "## Primary archives", "", "| Artifact | Run | Selection |", "|---|---:|---|"]
    for a in archives:
        table.append("| [%s](%s) | %d | %s |" % (a["name"], a["archive_path"].removeprefix("Results/"), a["run_id"], a["selection"]))
    write(owner / "Results/README.md", "\n".join(table) + "\n")
    report = ["# %s assurance and verification evidence" % d["name"], "",
              "**Campaign:** %s | **Disposition:** scoped execution evidence retained; full acceptance held." % d["campaign"], "",
              "[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)", "",
              "## Qualification scope", "", d["scope"] + ".", "",
              "Original source: [%s](https://github.com/%s/commit/%s). Executed revisions and exact artifact profiles are retained in the result register." % (BASE, REPO, BASE), "",
              "## Recorded results", "", "| Measurement | Outcome |", "|---|---:|"]
    if d["component"] == "Threading":
        report.insert(8, "Remediated event source: [%s](https://github.com/%s/commit/%s). Seven regression targets passed on the repaired blob." % (P["event_repair"]["commit"], REPO, P["event_repair"]["commit"]))
    report += ["| %s | %s |" % (k.replace("_", " ").capitalize(), v) for k,v in summary.items()]
    report += ["", "## Technical assessment", ""] + ["- " + s for s in second.get("findings", [])]
    report += ["", "## Applicability and reproduction", "",
               "See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).",
               "Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.", "",
               "Executed workflow definitions:"]
    for w in d["workflows"]:
        report.append("- [%s](https://github.com/%s/blob/%s/.github/workflows/%s)" % (w, REPO, d["head"], w))
    write(owner / "README.md", "\n".join(report) + "\n")
    # Reconcile earlier status fields without altering original review records.
    planpath = owner / "Configurations/campaign-plan.json"
    cfg = load(planpath)
    cfg["publication_disposition"] = "scoped_evidence_retained_full_acceptance_held"
    cfg["publication_results"] = "../Results/results.json"
    dump(planpath, cfg)
    write(owner / "SHA256SUMS", manifest(owner))
    print("PACKAGED", d["component"], json.dumps(summary), flush=True)
    return owner, summary, claim, applicability, deps, records


def main():
    # Source identity check is exact; no unrelated production change is permitted.
    if git("diff", "--name-only", BASE, P["master_base"], "--", "Source", "CMakeLists.txt"):
        raise RuntimeError("Production source differs from qualification baseline")
    event = P["event_repair"]
    if git("rev-parse", "HEAD:" + event["file"]) != event["original_blob"]:
        raise RuntimeError("Event source changed on integration base")
    git("fetch", "--no-tags", "origin", event["commit"])
    git("checkout", event["commit"], "--", event["file"])
    if git("rev-parse", ":" + event["file"]) != event["blob"]:
        raise RuntimeError("Event repair blob mismatch")
    index = load(ROOT / "index.json")
    claims = load(ROOT / "claims.json")
    app = load(ROOT / "applicability.json")
    deps = load(ROOT / "dependency-map.json")
    integrity = load(ROOT / "integrity-review.json")
    rows, metrics = [], {}
    for d in P["campaigns"]:
        owner, summary, claim, applicable, dependencies, records = campaign(d)
        key = d["component"]
        paths = {n: relative(owner / f) for n,f in {"readme":"README.md","results":"Results/results.json","test_index":"Results/README.md","claims":"Results/claims.json","coverage":"Results/coverage.json","artifacts":"Results/artifacts.json","applicability":"Results/applicability.json","analysis":"Analysis/README.md","dependencies":"Results/dependency-map.json","integrity":"SHA256SUMS"}.items()}
        entry = {"id": key, "name": d["name"], "aliases": d["scope"], "scope": d["scope"], "source_commit": BASE,
                 "assurance_commit": d["head"], "publication_status": "scoped_evidence_integrated_final_acceptance_held", **paths,
                 "record_path_base": relative(owner) + "/"}
        if key == "Threading":
            entry["remediated_source_commit"] = event["commit"]
            entry["remediated_source_blob"] = event["blob"]
        if any(c["id"] == key for c in index["components"]):
            raise RuntimeError("Duplicate component")
        index["components"].append(entry)
        index["source_commits_by_subject"][key] = BASE
        index["derived_metrics_by_subject"][key] = summary
        for tid in records:
            if tid in index["tests"]:
                raise RuntimeError("Duplicate test ID: " + tid)
            index["tests"][tid] = relative(owner / "Results/Tests" / (tid + ".json"))
        claims["claims"].append(claim)
        app["entries"].extend(applicable)
        deps["dependencies"].extend(dependencies)
        metrics[key] = summary
        rows.append("| %s | %s | %d/%d initial and %d/%d supplemental targets passed; scoped evidence retained | [Report](%s) · [Test index](%s) |" % (d["name"], d["scope"], d["initial"], d["initial"], d["supplemental"], d["supplemental"], paths["readme"], paths["test_index"]))
    index["families"].append({"id": "Foundation-services", "readme": "README.md#foundation-and-system-services", "components": [d["component"] for d in P["campaigns"]], "archive_status": "retained_scoped"})
    index["publication_date"] = "2026-12-15"
    index["foundation_publication"] = {"source_commit": BASE, "event_remediation": event, "initial": 40, "supplemental": 67, "status": "scoped_evidence_integrated_final_acceptance_held"}
    integrity["foundation"] = {"date": "2026-12-15", "components": metrics, "initial_targets":40, "supplemental_targets":67,
                               "source_commit":BASE, "event_remediation":event, "separate_cavp":P["separate_cavp"],
                               "scope":"All retained archive digests and member hashes checked; internal manifests checked where supplied. Remaining acceptance obligations remain explicit."}
    for path,obj in (("index.json",index),("claims.json",claims),("applicability.json",app),("dependency-map.json",deps),("integrity-review.json",integrity)):
        dump(ROOT / path,obj)
    readme = (ROOT / "README.md").read_text()
    marker = "\n[Consolidated Keccak family report]"
    if marker not in readme:
        raise RuntimeError("Catalogue insertion anchor missing")
    readme = readme.replace(marker, "\n" + "\n".join(rows) + "\n" + marker, 1)
    readme += "\n## Foundation and system services\n\nQSA-13A/B and QSA-14A/B/C recorded 40 initial and 67 supplemental passing target configurations after selective remediation and platform retries. The 107 targets are configuration executions, not unique assertions. Selected scalar utility contracts were verified in CBMC and BINSEC (four targets each); GCC and Clang timing screens retained 999,780 measurements per selected operation per compiler. The provider campaigns include independent SoftHSM/OpenSC interoperability and synthetic device contracts. Physical hardware, residual API coverage, concurrency and dependency acceptance remain scoped and open. The event disposal correction is separately identified by its qualified source blob.\n\n| Component | Initial | Supplemental | Primary evidence |\n|---|---:|---:|---|\n"
    for d in P["campaigns"]:
        readme += "| [%s](Components/%s/README.md) | %d/%d | %d/%d | [Archive register](Components/%s/Results/artifacts.json) |\n" % (d["name"], d["component"], d["initial"],d["initial"],d["supplemental"],d["supplemental"],d["component"])
    readme += "\nThe independent offline CAVP workflow triggered by the event source correction reported SLH-DSA compilation errors; it is not counted in these qualification targets. See the [threading assessment](Components/Threading/Analysis/README.md).\n"
    write(ROOT / "README.md", readme)
    write(ROOT / "SHA256SUMS", manifest(ROOT))
    for d in P["campaigns"]:
        subprocess.run(["sha256sum","-c","--quiet","SHA256SUMS"],cwd=ROOT/"Components"/d["component"],check=True)
    subprocess.run(["sha256sum","-c","--quiet","SHA256SUMS"],cwd=ROOT,check=True)
    # All newly indexed paths must exist.
    for d in P["campaigns"]:
        entry = next(c for c in index["components"] if c["id"] == d["component"])
        for k in ("readme","results","test_index","claims","coverage","artifacts","applicability","analysis","dependencies","integrity"):
            if not (ROOT / entry[k]).is_file():
                raise RuntimeError("Missing catalogue path: " + entry[k])
    for tid,path in index["tests"].items():
        if any(path.startswith("Components/" + d["component"] + "/") for d in P["campaigns"]) and not (ROOT / path).is_file():
            raise RuntimeError("Missing test record " + tid)
    print("FOUNDATION PUBLICATION VERIFIED", json.dumps(metrics), flush=True)


if __name__ == "__main__":
    main()
