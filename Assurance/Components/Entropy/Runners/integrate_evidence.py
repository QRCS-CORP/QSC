"""Integrate the source-pinned QSA-06 evidence without rerunning qualification."""
import collections
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import zipfile

A = pathlib.Path("Assurance")
E = A / "Components/Entropy"
R = E / "Results"
BASE = "4889ff080750cbbe490b18253040201a38863736"
CAMPAIGN = "ec813fe89824f3b7acfae7133fa8427cf0813122"
FAMILY = "Randomness-family"
SUBJECTS = ["Entropy", "CSG", "HCG", "SecureRandom"]
PREFIX = "Components/Entropy/Results/"
TESTS = R / "Tests"
ARCH = R / "Archives"
RAW = R / "Executions"

def read(p):
    return json.loads(p.read_text(encoding="utf-8"))

def write(p, j):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(j, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def sha(b):
    return hashlib.sha256(b).hexdigest()

def subject(t):
    for prefix, name in [("QSA-CSG-", "CSG"), ("QSA-HCG-", "HCG"),
                         ("QSA-SECURERANDOM-", "SecureRandom")]:
        if t.startswith(prefix):
            return name
    return "Entropy"

def discipline(t):
    for token, name in [("-CBMC-", "cbmc"), ("-BINSEC-", "binsec"),
                        ("-CT-", "timing"), ("-TSAN-", "threading"),
                        ("-FUZZ-", "fuzz")]:
        if token in t:
            return name
    return "functional"

def append_unique(arr, obj, key):
    assert not any(x[key] == obj[key] for x in arr), (key, obj[key])
    arr.append(obj)

def main():
    subprocess.run(["git", "diff", "--exit-code", BASE, "HEAD", "--",
                    "Source", "CMakeLists.txt", "cmake"], check=True)
    archive_register = []
    for source in ("artifacts.json", "supplemental-results.json", "final-gate-progress.json"):
        for a in read(R / source)["artifacts"]:
            archive_register.append({
                "artifact_id": a.get("artifact_id", a.get("id")),
                "run_id": a.get("run_id", a.get("workflow_run_id")),
                "job_id": a.get("job_id"),
                "name": a["name"], "sha256": a["sha256"],
                "size_bytes": a.get("size_bytes", a.get("byte_length")),
                "uri": a["uri"], "archive": "Results/Archives/" + a.get("archive_name", a["name"] + ".zip"),
                "original_register": source})
    assert len(archive_register) == len({a["artifact_id"] for a in archive_register}) == 36
    ARCH.mkdir(parents=True, exist_ok=True)
    TESTS.mkdir(parents=True, exist_ok=True)
    index = collections.defaultdict(list)
    functional = collections.Counter()
    manifest_count = 0
    for a in archive_register:
        aid = a["artifact_id"]
        archive = E / a["archive"]
        if len(sys.argv) > 1:
            archive.write_bytes((pathlib.Path(sys.argv[1]) / archive.name).read_bytes())
        else:
            with archive.open("wb") as stream:
                subprocess.run(["gh", "api", f"repos/QRCS-CORP/QSC/actions/artifacts/{aid}/zip"],
                               stdout=stream, check=True)
        data = archive.read_bytes()
        assert len(data) == a["size_bytes"], (aid, "size")
        assert sha(data) == a["sha256"], (aid, "digest")
        count = 0
        with zipfile.ZipFile(archive) as z:
            names = set(z.namelist())
            for manifest in sorted(n for n in names if pathlib.PurePosixPath(n).name == "SHA256SUMS"):
                for line in z.read(manifest).decode("utf-8").splitlines():
                    h, member = line.split(maxsplit=1)
                    member = member.lstrip("*").removeprefix("./")
                    target = str(pathlib.PurePosixPath(manifest).parent / member)
                    assert target in names and sha(z.read(target)) == h, (aid, target)
                    count += 1
            a["manifest_entries_verified"] = count
            manifest_count += count
            candidates = sorted(n for n in names if pathlib.PurePosixPath(n).name == "results.json")
            assert len(candidates) <= 1, (aid, candidates)
            if not candidates:
                assert "preflight" in a["name"]
                continue
            member = candidates[0]
            raw = RAW / str(aid) / member
            raw.parent.mkdir(parents=True, exist_ok=True)
            raw.write_bytes(z.read(member))
            j = read(raw)
            assert j["source_commit"] == BASE, (aid, j.get("source_commit"))
            a["raw_result"] = raw.relative_to(E).as_posix()
            a["execution_status"] = j.get("status")
            def add(t, mode=None, group=None):
                tid = t["id"]
                assert re.fullmatch(r"QSA-[A-Z0-9-]+", tid), tid
                d = discipline(tid)
                selection = "superseded" if tid == "QSA-CSG-CBMC-001" and t.get("status") == "review_required" else "current"
                # The original failed CSG bounded result is retained even if its status vocabulary differs.
                if tid == "QSA-CSG-CBMC-001" and a["run_id"] == 49420158696:
                    selection = "superseded"
                entry = {"artifact_id": aid, "run_id": a["run_id"],
                         "source_commit": BASE, "assurance_commit": j.get("assurance_commit"),
                         "selection": selection, "subject_id": subject(tid), "discipline": d,
                         "mode": mode, "compiler": j.get("compiler"), "backend": j.get("backend"),
                         "platform": j.get("platform"), "observation": t,
                         "primary_archive": a["archive"], "raw_result": a["raw_result"],
                         "primary_member": member}
                if group is not None:
                    entry["harness"] = group.get("kind")
                    entry["binary_sha256"] = group.get("binary_sha256")
                for candidate in (t.get("trace"), t.get("log")):
                    if isinstance(candidate, str):
                        path = str(pathlib.PurePosixPath(member).parent / candidate)
                        if path in names:
                            entry["primary_member"] = path
                            break
                index[tid].append(entry)
            for group in j.get("results", []):
                for t in group["tests"]:
                    functional[t["status"]] += 1
                    add(t, group.get("mode"), group)
            for t in j.get("tests", []):
                add(t)
            if "test_id" in j:
                add({"id": j["test_id"], "status": j["status"],
                     "scope": j["scope"], "completed_runs": j.get("completed_runs", j.get("runs_completed", 50000))},
                    j.get("mode"))
        print(f"Verified {aid}: {count} internal manifest entries", flush=True)
    assert manifest_count == 891, manifest_count
    assert functional == {"pass": 372, "unavailable": 12, "not_applicable": 2}, functional
    assert len(index) == 52 and sum(map(len, index.values())) == 416
    for tid, executions in sorted(index.items()):
        write(TESTS / (tid + ".json"), {"schema_version": "1.0", "id": tid, "test_id": tid,
              "component": "Entropy", "subject_id": subject(tid), "acceptance": "reviewed_scoped",
              "evidence_class": "executed", "executions": executions})
    write(R / "retained-archives.json", {"schema_version": "1.0", "source_commit": BASE,
          "archive_count": len(archive_register), "internal_manifest_entries_verified": manifest_count,
          "artifacts": archive_register})
    # Preserve the original campaign registers and append a central publication overlay.
    metrics = {"named_group_executions": sum(functional.values()), "passed": functional["pass"],
               "unavailable": functional["unavailable"], "not_applicable": functional["not_applicable"],
               "failed": 0, "reference_output_comparisons": 2160,
               "deterministic_property_corpus_cases": 20480, "fuzz_executions": 50000,
               "cbmc_verified_targets": 4, "binsec_verified_targets": 4,
               "timing_target_profile_executions": 4, "static_warnings": 0,
               "performance_batches": 370, "primary_archives": 36,
               "internal_manifest_entries_verified": manifest_count,
               "stable_test_ids": len(index), "indexed_execution_records": sum(map(len,index.values()))}
    catalogue = read(A / "index.json")
    scopes = {
        "Entropy": ("Entropy collection and platform random providers", "ACP, CJP, RDP, CSP, ETR", "QSA-06A native and synthetic provider request, failure and conditioning contracts"),
        "CSG": ("Cryptographic Sponge Generator", "CSG, XDRBG-256 candidate, SHAKE256", "QSA-06B deterministic strict/compatibility and automatic generation, reseed and disposal"),
        "HCG": ("HMAC Cryptographic Generator", "HCG, HMAC-DRBG SHA-512", "QSA-06B deterministic and automatic generator, update, reseed and disposal"),
        "SecureRandom": ("Secure random services", "SecureRandom, secrand", "QSA-06B synchronized CSG cache, integer mapping and lifecycle")}
    for cid in SUBJECTS:
        name, aliases, scope = scopes[cid]
        append_unique(catalogue["components"], {
            "id":cid,"name":name,"aliases":aliases,"scope":scope,"source_commit":BASE,
            "assurance_commit":CAMPAIGN,"publication_status":"scoped_evidence_integrated_final_acceptance_held",
            "readme":f"Components/{cid}/README.md","results":PREFIX+"results.json",
            "test_index":PREFIX+"README.md","claims":PREFIX+"claims.json","coverage":PREFIX+"coverage.json",
            "artifacts":PREFIX+"retained-archives.json","applicability":PREFIX+"applicability.json",
            "analysis":"Components/Entropy/Extended-Analysis/README.md","dependencies":PREFIX+"dependency-map.json",
            "integrity":f"Components/{cid}/SHA256SUMS","record_path_base":"Components/Entropy/",
            "shared_campaign":"QSA-06A/QSA-06B","supplemental_results":PREFIX+"supplemental-results.json",
            "final_gate_results":PREFIX+"final-gate-progress.json"}, "id")
        catalogue["source_commits_by_subject"][cid] = BASE
    append_unique(catalogue["families"], {"id":FAMILY,"readme":"Components/Entropy/README.md",
                  "components":SUBJECTS,"archive_status":"retained_scoped","archive_index":PREFIX+"retained-archives.json"}, "id")
    for tid in sorted(index):
        assert tid not in catalogue["tests"], tid
        catalogue["tests"][tid] = PREFIX+"Tests/"+tid+".json"
    catalogue["derived_metrics_by_subject"][FAMILY] = metrics
    write(A / "index.json", catalogue)
    claims = read(A / "claims.json")
    for c in read(R / "claims.json")["claims"]:
        ids = c.get("test_ids", [])
        assert all(t in index for t in ids), ids
        subjects = sorted({subject(t) for t in ids}) or SUBJECTS
        append_unique(claims["claims"], {"claim_id":c["id"],"subject_id":subjects[0] if len(subjects)==1 else "Entropy",
                      "subjects":subjects,"property":"acceptance" if c["status"]=="held" else c["evidence_class"],
                      "statement":c["statement"],"scope":"Shared QSA-06 campaign; exact recorded profiles and models",
                      "evidence_class":c["evidence_class"],"status":"held" if c["status"]=="held" else "scoped_result_recorded",
                      "supporting_test_ids":ids,"record":PREFIX+"claims.json","review_status":"pending" if c["status"]=="held" else "scoped_review",
                      "source_commit":BASE}, "claim_id")
    write(A / "claims.json", claims)
    applicability = read(A / "applicability.json")
    for d in read(R / "applicability.json")["disciplines"]:
        # Family-level entries preserve explicit scope instead of multiplying shared totals across subjects.
        applicability["entries"].append({"subject_id":"Entropy","subjects":SUBJECTS,
            "discipline":d["discipline"],"classification":"shared_campaign_scope",
            "evidence_status":d["status"],"reason":d["scope"],"test_ids":[],
            "source_commit":BASE,"record":PREFIX+"applicability.json"})
    write(A / "applicability.json", applicability)
    dependencies = read(A / "dependency-map.json")
    for d in read(R / "dependency-map.json")["dependencies"]:
        dependencies["dependencies"].append({"subject":d["subject"],"upstream":d["dependency"],
             "property":d["property"],"record":PREFIX+"dependency-map.json","source_commit":BASE,
             "condition":"Match source, configuration and accepted upstream property before inheritance; no duplicate foundation qualification.",
             "status":d["status"]})
    dependencies["qsa06_foundation_gate"] = read(R / "dependency-map.json")["foundation_gate"]
    write(A / "dependency-map.json", dependencies)
    integrity = read(A / "integrity-review.json")
    integrity["indexed_test_ids"] = len(catalogue["tests"])
    integrity["indexed_execution_records"] += metrics["indexed_execution_records"]
    integrity["qsa06"] = {"integration_date":"2026-12-14","tested_source":BASE,"assurance_commit":CAMPAIGN,
        "metrics":metrics,"archive_register":PREFIX+"retained-archives.json",
        "component_manifest":"Components/Entropy/SHA256SUMS",
        "scope":"Original archives and internal manifests independently verified. Historical failures retained; no qualification rerun. Transitive acceptance held."}
    integrity["open_items"].append("QSA-06: upstream utilities/threading/networking acceptance and physical ETR qualification remain conditional.")
    write(A / "integrity-review.json", integrity)
    # Add catalogue and repository discovery without replacing unrelated prior sections.
    p = A / "README.md"
    text = p.read_text(encoding="utf-8")
    anchor = "\n[Consolidated Keccak family report]"
    assert anchor in text
    rows = "".join(f"| {scopes[c][0]} | {scopes[c][1]} | Scoped implementation qualification complete; transitive acceptance held | [Report](Components/{c}/README.md) · [Test index](Components/Entropy/Results/README.md) |\n" for c in SUBJECTS)
    text = text.replace(anchor,"\n"+rows+anchor,1)
    section = "\n### Randomness qualification (QSA-06A / QSA-06B)\n\n"
    section += "Entropy providers, CSG, HCG and SecureRandom completed the registered implementation qualification. The shared campaign records 372 passing named executions, 12 unavailable RDP observations, two non-applicable Darwin status-failure observations and zero failed named executions. Independent reference output comparisons: 2,160; deterministic property cases: 20,480; instrumented fuzz executions: 50,000. Four bounded CBMC targets, four scalar relational BINSEC targets and four scalar Dudect timing target/profile measurements completed. All 36 original and retry archives and 891 internal manifest entries were verified. The 52 stable test IDs resolve to 416 execution records, including controls and the superseded CSG verification attempt. These counts retain their original units and are shared across all four component pages.\n\n"
    section += "[Randomness results](Components/Entropy/Results/README.md) · [Retained archives](Components/Entropy/Results/retained-archives.json) · [Extended analysis](Components/Entropy/Extended-Analysis/README.md) · [Final-gate results](Components/Entropy/Results/final-gate-progress.json). Upstream QSA-13A/14A/14B acceptance remains separate; physical ETR qualification is conditional. No new execution is asserted by integration.\n"
    assert "\n## Verification disciplines and test discovery" in text
    text = text.replace("\n## Verification disciplines and test discovery", section+"\n## Verification disciplines and test discovery",1)
    p.write_text(text,encoding="utf-8")
    p=pathlib.Path("README.md")
    text=p.read_text(encoding="utf-8")
    anchor="[PBMAC1](Assurance/Components/PBMAC1/README.md)"
    assert anchor in text
    text=text.replace(anchor,anchor+" · [Randomness and entropy](Assurance/Components/Entropy/README.md) · [CSG](Assurance/Components/CSG/README.md) · [HCG](Assurance/Components/HCG/README.md) · [SecureRandom](Assurance/Components/SecureRandom/README.md)",1)
    text=text.replace("and SHA-2 family campaigns.", "SHA-2 family and randomness campaigns.",1)
    text=text.replace("359 stable test identifiers",f"{len(catalogue['tests'])} stable test identifiers",1)
    text=text.replace("2,626 indexed execution records",f"{integrity['indexed_execution_records']:,} indexed execution records",1)
    p.write_text(text,encoding="utf-8")
    p=R/"README.md"
    with p.open("a",encoding="utf-8") as f:
        f.write("\n## Integrated primary evidence\n\nAll 36 original ZIP archives are retained under [Archives](Archives/). [Retained archive register](retained-archives.json) identifies their exact SHA-256, original run and local path. [Individual test records](Tests/) and [original execution JSON](Executions/) provide machine-readable discovery. The archives remain the primary evidence; original records and the superseded verification attempt are retained unchanged.\n")
    # Recompute root manifest for all tracked/present evidence and scoped component manifests.
    def manifest(directory):
        target=directory/"SHA256SUMS"
        rows=[]
        for path in sorted(directory.rglob("*")):
            if path.is_file() and path!=target:
                rows.append(f"{sha(path.read_bytes())}  {path.relative_to(directory).as_posix()}\n")
        target.write_text("".join(rows),encoding="utf-8")
        return len(rows)
    for s in SUBJECTS:
        manifest(A/"Components"/s)
    total=manifest(A)
    # Ensure every new index record, component path, and archive member is resolvable.
    for t in index:
        assert (A/catalogue["tests"][t]).is_file()
    for c in catalogue["components"][-4:]:
        for k in ("readme","results","test_index","claims","coverage","artifacts","applicability","analysis","dependencies","integrity"):
            assert (A/c[k]).is_file(), (c["id"],k)
    subprocess.run(["sha256sum","-c","--quiet","SHA256SUMS"],cwd=A,check=True)
    print(json.dumps({"integrated":metrics,"root_manifest_entries":total,
                      "catalogue_test_ids":len(catalogue["tests"]),
                      "catalogue_execution_records":integrity["indexed_execution_records"]}),flush=True)

if __name__ == "__main__":
    main()
