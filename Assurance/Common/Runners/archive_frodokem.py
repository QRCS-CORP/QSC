"""Publish source-pinned FrodoKEM conformance records and catalogue entries."""
import collections
import json
import re
import subprocess
import zipfile
from pathlib import Path
from archive_pqc import ROOT, archive, dump, git, hash_bytes, manifest, read, rel, require, safe, write

REPO = "QRCS-CORP/QSC"
BASE = "0b0971465700d73aa1bc27854e97826b07871cbf"
REV = "f295ee0dce36a2c336673f4f4149ae2ef2aee210"
RUN = 49940506409
OWNER = ROOT / "Components/FrodoKEM"
OUT = OWNER / "Results"
STATUS = "native_functional_conformance_complete_extended_acceptance_held"
SUBJECT = "FrodoKEM"
SCOPE = "FrodoKEM-640/976/1344-SHAKE qualified and generic APIs; scalar, AVX2, AVX-512 and ARM64"
TIDS = ["QSA-FRODO-"+p+"-KAT-001" for p in ("640","976","1344","GENERIC")]
RUN_URL = f"https://github.com/{REPO}/actions/runs/{RUN}/attempts/2"
METADATA = OWNER / "Configurations/publication.json"

def main():
    require(git("rev-parse", "origin/master") == BASE, "Master advanced; publication requires reconciliation")
    require(git("merge-base", BASE, "HEAD") == BASE, "Source base not an ancestor")
    subprocess.run(["git","diff","--exit-code",BASE,"HEAD","--","Source","CMakeLists.txt","cmake"],check=True)
    plan = read(METADATA)
    records = collections.defaultdict(list)
    metrics = collections.Counter()
    artifacts = []
    executions = []
    selected = {}
    for a in plan["artifacts"]:
        require(a["workflow_run"]["head_sha"] == REV and a["workflow_run"]["id"] == RUN, "Wrong artifact revision")
        profile, attempt = a["name"].removeprefix("qsa07b-").rsplit(f"-{RUN}-",1)
        attempt = int(attempt)
        if profile not in selected or attempt > selected[profile][0]:
            selected[profile] = (attempt, a["id"])
    require(len(selected) == 18 and len(plan["artifacts"]) == 20, "Unexpected artifact selection")
    for a in plan["artifacts"]:
        profile, attempt = a["name"].removeprefix("qsa07b-").rsplit(f"-{RUN}-",1)
        current = a["id"] == selected[profile][1]
        path = archive(a, OWNER, REPO, None)
        with zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if not n.endswith("/")]
            require(len(names) == len(set(names)) and all(safe(n) for n in names), "Unsafe or duplicate member")
            members = {n:hash_bytes(z.read(n)) for n in names}
            require("results.json" in members and "SHA256SUMS" in members, "Missing primary record")
            internal = {}
            for line in z.read("SHA256SUMS").decode().splitlines():
                digest, name = line.split("  ",1)
                require(name not in internal and members.get(name) == digest, "Internal manifest mismatch")
                internal[name] = digest
            require(set(internal) == set(members)-{"SHA256SUMS"}, "Incomplete internal manifest")
            metrics["archive_members_hashed"] += len(members)
            metrics["internal_manifest_entries_verified"] += len(internal)
            r = json.loads(z.read("results.json"))
            require(r["source_commit"] == BASE and r["assurance_commit"] == REV and r["campaign"] == "QSA-07B", "Result provenance mismatch")
            require(profile == "-".join((r["compiler"],r["backend"],r["profile"])), "Profile identity mismatch")
            eid = str(a["id"])
            artifact = {"artifact_id":a["id"],"name":a["name"],"run_id":RUN,"attempt":int(attempt),"selection":"current" if current else "superseded_host_preflight","path":rel(path),"size_in_bytes":a["size_in_bytes"],"sha256":a["digest"].removeprefix("sha256:"),"members":members,"internal_manifest_entries_verified":len(internal)}
            artifacts.append(artifact)
            r["artifact_id"] = a["id"]
            r["archive"] = rel(path)
            r["selection"] = artifact["selection"]
            r["run_id"] = RUN
            r["attempt"] = int(attempt)
            if not current:
                require("CPU features unavailable" in r.get("error","") and not r["results"], "Unexpected superseded outcome")
                metrics["superseded_host_preflights"] += 1
            else:
                require(r["status"] == "executed_review_pending" and len(r["results"]) == 3, "Incomplete execution")
                count = 100 if r["profile"] == "release" else 10
                require(r["vectors_per_parameter"] == count, "Incorrect vector count")
                require(members["frodo_kat.inc"] == r["kat_include_sha256"], "Fixture slice hash mismatch")
                configs = {c["configuration"]:c for c in r["results"]}
                require(set(configs)=={"qualified-and-generic-1344","generic-640","generic-976"}, "Incorrect build set")
                for label,c in configs.items():
                    expected = set(TIDS if label.startswith("qualified") else TIDS[-1:])
                    logname = label+"-run.log"
                    log = z.read(logname).decode(errors="replace")
                    raw = re.findall(r"^PASS (QSA-FRODO-[A-Z0-9-]+) cpu_seconds=(\S+)",log,re.M)
                    require(len(raw)==len(expected) and {i for i,t in raw}==expected and [list(x) for x in raw]==c["tests"], "Result/log inconsistency")
                    require("SUMMARY 0 failed" in log and not re.search(r"^FAIL\b|^SUMMARY [1-9]|ERROR: AddressSanitizer|runtime error:",log,re.M),"Failed functional or sanitizer record")
                    binary = label+("/qualify.exe" if r["compiler"]=="msvc" else "/qualify")
                    require(members.get(binary)==c["binary_sha256"], "Executed binary hash mismatch")
                    for tid,t in raw:
                        param = label.rsplit("-",1)[-1] if tid==TIDS[-1] else tid.split("-")[2]
                        cases = 1 if tid==TIDS[-1] else count
                        observation = {"id":tid,"status":"pass","parameter_set":param,"cases":cases,"cpu_seconds":t,"compiler":r["compiler"],"backend":r["backend"],"profile":r["profile"],"configuration":label,"run_id":RUN,"attempt":int(attempt),"artifact_id":a["id"],"archive":rel(path),"member":logname,"execution_record":rel(OUT/"Executions"/(eid+".json")),"binary_sha256":c["binary_sha256"]}
                        records[tid].append(observation)
                        metrics["native_functional_groups"]+=1
                        metrics["native_functional_cases"]+=cases
                        if r["profile"]=="sanitizer":
                            metrics["sanitizer_groups"]+=1
                            metrics["sanitizer_cases"]+=cases
                metrics["successful_jobs"]+=1
                metrics[r["profile"]+"_profiles"]+=1
                metrics["successful_builds"]+=len(configs)
            dump(OUT/"Executions"/(eid+".json"),r)
            executions.append({"artifact_id":a["id"],"profile":profile,"attempt":int(attempt),"selection":artifact["selection"],"record":rel(OUT/"Executions"/(eid+".json"))})
    metrics.update({"original_archives":len(artifacts),"accepted_archives":metrics["successful_jobs"],"native_profiles":len(selected),"stable_test_ids":len(records),"indexed_observations":sum(map(len,records.values())),"distinct_reference_derived_records":300,"workflows":1})
    require(all(metrics[k]==v for k,v in {"successful_jobs":18,"release_profiles":10,"sanitizer_profiles":8,"successful_builds":54,"native_functional_groups":108,"native_functional_cases":3294,"sanitizer_groups":48,"sanitizer_cases":264,"stable_test_ids":4,"superseded_host_preflights":2}.items()), "Aggregate mismatch")
    for tid,items in sorted(records.items()):
        dump(OUT/"Tests"/(tid+".json"),{"schema_version":"1.0","id":tid,"subject_id":SUBJECT,"source_commit":BASE,"observations":items})
    test_index = {tid:rel(OUT/"Tests"/(tid+".json")) for tid in sorted(records)}
    dump(OUT/"results.json",{"schema_version":"1.0","component":SUBJECT,"campaign":"QSA-07B","source_commit":BASE,"assurance_commit":REV,"status":STATUS,"summary":metrics,"runs":[{"id":RUN,"url":RUN_URL,"attempt":2,"successful_jobs":18,"executions":executions}],"test_index":test_index})
    dump(OUT/"artifacts.json",{"schema_version":"1.0","component":SUBJECT,"artifacts":artifacts})
    claims = [{"claim_id":"QSA-07B-NATIVE-KAT","subject_id":SUBJECT,"statement":"All 18 accepted native profiles matched the retained reference-derived known-answer digests and passed implemented functional guards.","property":"functional_conformance","scope":SCOPE,"evidence_class":"executed","status":"scoped_result_recorded","supporting_test_ids":TIDS,"record":rel(OUT/"results.json"),"review_status":"scoped_execution_reviewed"},{"claim_id":"QSA-07B-SANITIZER","subject_id":SUBJECT,"statement":"Eight sanitizer profiles completed all exercised groups with zero reported sanitizer failures.","property":"dynamic_analysis","scope":SCOPE,"evidence_class":"executed","status":"scoped_result_recorded","supporting_test_ids":TIDS,"record":rel(OUT/"results.json"),"review_status":"scoped_execution_reviewed"}]
    pending = {"independent_reference":"Reproduce the original public KAT corpus with an independent implementation.","static_analysis_and_coverage":"Execute and retain static analysis and source coverage observations.","api_lifecycle_concurrency":"Extend API, lifecycle and concurrency qualification beyond the exercised callbacks.","targeted_fuzzing_and_native_faults":"Execute targeted robustness and platform-native fault qualification.","timing_and_formal_verification":"Complete timing, bounded and relational machine-code verification and semantic review.","transitive_dependencies":"Accept inherited dependency properties for matching configuration and revision."}
    app = [{"subject_id":SUBJECT,"discipline":k,"classification":"required_review","evidence_status":"held","reason":v,"test_ids":[]} for k,v in pending.items()]
    app += [{"subject_id":SUBJECT,"discipline":"native_functional_conformance","classification":"in_scope","evidence_status":"executed_reviewed","reason":"All accepted release and sanitizer groups completed.","test_ids":TIDS},{"subject_id":SUBJECT,"discipline":"frodo_aes_variants","classification":"outside_native_api_scope","evidence_status":"not_applicable_to_tested_api","reason":"This campaign covers the SHAKE variants.","test_ids":[]}]
    deps = [{"subject":SUBJECT,"upstream":up,"property":prop,"condition":"Matching source, configuration and relevant implementation assumptions; inherited acceptance held.","status":"held","source_commit":BASE} for up,prop in (("Keccak","SHAKE/SHA3"),("SecureRandom","Production RNG callback and entropy service"),("IntUtils","Integer and conversion primitives"),("MemUtils","Memory operations"))]
    dump(OUT/"claims.json",{"schema_version":"1.0","claims":claims})
    dump(OUT/"applicability.json",{"schema_version":"1.0","entries":app})
    dump(OUT/"dependency-map.json",{"schema_version":"1.0","dependencies":deps})
    write(OUT/"README.md","# FrodoKEM test index\n\n| Test identifier | Scope | Observations |\n|---|---|---:|\n"+"".join(f"| [{tid}](Tests/{tid}.json) | {'Generic API, all three selectors' if tid==TIDS[-1] else 'Qualified API, FrodoKEM-'+tid.split('-')[2]} | {len(records[tid])} |\n" for tid in sorted(records))+"\n[Result register](results.json) · [Archive register](artifacts.json) · [Execution records](Executions/) · [Claims](claims.json) · [Applicability](applicability.json) · [Dependencies](dependency-map.json)\n")
    write(OWNER/"Analysis/README.md","# FrodoKEM technical assessment\n\nNative functional conformance is supported by zero failing groups across 18 accepted profiles, including eight sanitizer profiles. All three SHAKE parameter sets matched retained reference-derived digests. This establishes correspondence for the exercised records, not independent implementation reproduction or a general leakage claim. Two superseded CPU-feature preflight records are retained separately; no production source changes were required.\n\n## Remaining acceptance obligations\n\n"+"".join("- "+v+"\n" for v in pending.values())+"\n[Results](../Results/results.json) · [Applicability](../Results/applicability.json) · [Dependencies](../Results/dependency-map.json)\n")
    report = (OWNER/"README.md").read_text(encoding="utf-8")
    report = report.replace("@MEMBERS@",f"{metrics['archive_members_hashed']:,}").replace("@MANIFEST@",f"{metrics['internal_manifest_entries_verified']:,}")
    write(OWNER/"README.md",report)
    write(OWNER/"SHA256SUMS",manifest(OWNER))
    paths = {k:rel(OWNER/f) for k,f in {"readme":"README.md","results":"Results/results.json","test_index":"Results/README.md","claims":"Results/claims.json","artifacts":"Results/artifacts.json","applicability":"Results/applicability.json","analysis":"Analysis/README.md","dependencies":"Results/dependency-map.json","integrity":"SHA256SUMS"}.items()}
    index, masterclaims, masterapp, masterdeps, integrity = [read(ROOT/n) for n in ("index.json","claims.json","applicability.json","dependency-map.json","integrity-review.json")]
    require(all(c["id"]!=SUBJECT for c in index["components"]), "FrodoKEM already integrated")
    index["components"].append({"id":SUBJECT,"name":"FrodoKEM key encapsulation","aliases":"FrodoKEM-640/976/1344-SHAKE","scope":SCOPE,"source_commit":BASE,"assurance_commit":REV,"publication_status":STATUS,"record_path_base":rel(OWNER)+"/",**paths})
    index["source_commits_by_subject"][SUBJECT]=BASE
    index["derived_metrics_by_subject"][SUBJECT]=metrics
    for tid,path in test_index.items():
        require(tid not in index["tests"],"Duplicate stable test identifier")
        index["tests"][tid]=path
    index["publication_date"]="2026-12-16"
    index["pqc_qsa07b"]={"status":STATUS,"master_source":BASE,"components":{SUBJECT:metrics}}
    masterclaims["claims"].extend(claims)
    masterapp["entries"].extend(app)
    masterdeps["dependencies"].extend(deps)
    integrity["qsa07b"]={"date":"2026-12-16","master_source":BASE,"components":{SUBJECT:metrics},"scope":"Artifact API SHA-256 and size matched; every archive member hashed and internal manifest verified. Accepted and superseded host preflight records are explicitly separated."}
    for n,obj in zip(("index.json","claims.json","applicability.json","dependency-map.json","integrity-review.json"),(index,masterclaims,masterapp,masterdeps,integrity)):
        dump(ROOT/n,obj)
    rd=(ROOT/"README.md").read_text(encoding="utf-8")
    lines=rd.splitlines()
    pos=next(i for i,line in enumerate(lines) if line.startswith("| ML-DSA (Dilithium)"))
    lines.insert(pos+1,"| FrodoKEM key encapsulation | "+SCOPE+" | 18/18 accepted native jobs successful; extended acceptance held | [Report](Components/FrodoKEM/README.md) · [Test index](Components/FrodoKEM/Results/README.md) |")
    rd="\n".join(lines)+"\n"
    rd+="\n### FrodoKEM native conformance (QSA-07B)\n\n[FrodoKEM](Components/FrodoKEM/README.md) completed 18 native release and sanitizer profiles, comprising 108 named functional group observations and 3,294 reference-derived record executions across all three SHAKE parameter sets. The 18 accepted archives and two superseded host preflight records are retained with integrity manifests. Extended analysis and inherited dependency acceptance remain held.\n"
    write(ROOT/"README.md",rd)
    rr=Path("README.md")
    s=rr.read_text(encoding="utf-8")
    anchor="[ML-DSA](Assurance/Components/ML-DSA/README.md)"
    require(anchor in s,"Main README link anchor missing")
    s=s.replace(anchor,anchor+" · [FrodoKEM](Assurance/Components/FrodoKEM/README.md)",1)
    s,n=re.subn(r"\[[\d,]+ stable test identifiers?\]\(Assurance/index\.json\)",f"[{len(index['tests']):,} stable test identifiers](Assurance/index.json)",s,count=1)
    require(n==1,"Main README stable ID count anchor missing")
    anchorline=next(line for line in s.splitlines() if line.startswith("The [QSC Assurance catalogue]"))
    s=s.replace(anchorline,anchorline+" [FrodoKEM](Assurance/Components/FrodoKEM/README.md) recorded 18 successful native profiles and 3,294 reference-derived record executions across the three SHAKE parameter sets.",1)
    write(rr,s)
    for k,v in paths.items():
        require((ROOT/v).is_file(),f"Missing catalogue file: {k}")
    write(ROOT/"SHA256SUMS",manifest(ROOT))
    subprocess.run(["sha256sum","-c","--quiet","SHA256SUMS"],cwd=OWNER,check=True)
    subprocess.run(["sha256sum","-c","--quiet","SHA256SUMS"],cwd=ROOT,check=True)
    print("PUBLICATION VERIFIED",json.dumps(metrics),flush=True)

if __name__=="__main__":
    main()
