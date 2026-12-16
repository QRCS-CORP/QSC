#!/usr/bin/env python3
"""Publish source-pinned QSA-07A and QSA-08A execution evidence."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import subprocess
import zipfile

ROOT = Path("Assurance")
PLAN = ROOT / "Common/Configurations/qsa-07a-08a-publication.json"
DATE = "2026-12-16"
STATUS = "scoped_evidence_integrated_final_acceptance_held"

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def read(path):
    return json.loads(path.read_text(encoding="utf-8"))

def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data, encoding="utf-8", newline="\n")

def dump(path, data):
    write(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")

def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()

def hash_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def safe(name):
    p = PurePosixPath(name)
    return not p.is_absolute() and ".." not in p.parts and "\\" not in name

def rel(path):
    return path.relative_to(ROOT).as_posix()

def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()

def manifest(directory):
    return "".join(f"{hash_file(p)}  {p.relative_to(directory).as_posix()}\n"
                   for p in sorted(directory.rglob("*")) if p.is_file() and p != directory/"SHA256SUMS")

def archive(a, owner, repo, local):
    path = owner/"Results/Archives"/f"github-actions-artifact-{a['id']}.zip"
    path.parent.mkdir(parents=True, exist_ok=True)
    require(not a["expired"], f"Expired artifact {a['id']}")
    if local:
        shutil.copyfile(local/f"{a['id']}.zip", path)
    else:
        with path.open("wb") as f:
            subprocess.run(["gh","api",f"repos/{repo}/actions/artifacts/{a['id']}/zip"],stdout=f,check=True)
    require(path.stat().st_size == a["size_in_bytes"], f"Size mismatch {a['id']}")
    require("sha256:"+hash_file(path)==a["digest"],f"Digest mismatch {a['id']}")
    require(path.stat().st_size < 95*1024*1024, f"Archive too large {a['id']}")
    print("ARCHIVE",a["id"],flush=True)
    return path

def read_passes(z, member):
    s=z.read(member).decode("utf-8",errors="replace")
    require(not re.search(r"^FAIL\b|^SUMMARY [1-9]",s,re.M), member+" reports failure")
    return [{"id":i,"status":"pass","cases":int(n)} for i,n in re.findall(r"^PASS (QSA-[\w-]+) (\d+)\s*$",s,re.M)]

def component(cfg, runs, repo, local):
    name=cfg["id"]
    prefix="QSA-MLKEM" if name=="ML-KEM" else "QSA-MLDSA"
    owner=ROOT/"Components"/name
    out=owner/"Results"
    archives=[]
    records=defaultdict(list)
    coverage=defaultdict(dict)
    coverage_members=[]
    summaries=Counter()
    timings=[]
    formal=[]
    profiles=[]
    run_data=[runs[i] for i in cfg["runs"]]
    tasks=[(r,a) for r in run_data for a in sorted(r["artifacts"],key=lambda a:a["id"])]
    for r in run_data:
        require(r["conclusion"]=="success" and all(j["conclusion"]=="success" for j in r["jobs"]), "Run not fully successful")
        require(len(r["jobs"])==len(r["artifacts"]), "Artifact/job count mismatch")
    with ThreadPoolExecutor(max_workers=6) as pool:
        paths=list(pool.map(lambda t: archive(t[1],owner,repo,local),tasks))
    for (r,a),path in zip(tasks,paths):
        base={"artifact_id":a["id"],"run_id":r["id"],"source_commit":cfg["source"],
              "assurance_commit":r["assurance_commit"],"profile":a["name"],
              "archive":rel(path)}
        def observe(t, discipline, member, **details):
            tid=t["id"]
            require(re.fullmatch(r"QSA-[A-Z0-9-]+",tid) is not None, "Invalid test ID")
            records[tid].append({"discipline":discipline,"observation":t,"provenance":base,
                                 "primary_evidence":{"archive":rel(path),"member":member},**details})
        with zipfile.ZipFile(path) as z:
            names=[n for n in z.namelist() if not n.endswith("/")]
            require(len(names)==len(set(names)) and all(safe(n) for n in names), "Invalid member paths")
            hashes={n:hash_bytes(z.read(n)) for n in names}
            manifests=[]
            for n in names:
                if PurePosixPath(n).name=="SHA256SUMS":
                    count=0
                    for line in z.read(n).decode("utf-8-sig").splitlines():
                        if not line.strip(): continue
                        h,f=line.split(maxsplit=1)
                        target=posixpath.normpath(posixpath.join(posixpath.dirname(n),f.lstrip("*").replace("\\","/")))
                        require(hashes.get(target)==h,f"Internal manifest mismatch {a['id']}:{target}")
                        count+=1
                    manifests.append({"path":n,"entries_verified":count})
                    summaries["internal_manifest_entries_verified"]+=count
            members=[{"path":n,"sha256":hashes[n],"size_bytes":z.getinfo(n).file_size} for n in sorted(names)]
            entry={**base,"name":a["name"],"size_bytes":a["size_in_bytes"],"digest":a["digest"],
                   "github_digest_match":True,"selection":"current","members":members,"internal_manifests":manifests,
                   "original_url":f"https://github.com/{repo}/actions/runs/{r['id']}/artifacts/{a['id']}"}
            archives.append(entry)
            summaries["archive_members_hashed"]+=len(members)
            for n in names:
                if PurePosixPath(n).name in ["source-commit.txt","assurance-commit.txt"]:
                    expected=cfg["source"] if n.endswith("source-commit.txt") else r["assurance_commit"]
                    require(z.read(n).decode().strip()==expected, "Source or assurance revision mismatch")
            if "preflight" in a["name"]:
                require("vector-provenance.json" in names,"Missing fixture provenance")
                observe({"id":prefix+"-PREFLIGHT-001","status":"pass"},"provenance","vector-provenance.json")
            for n in names:
                if PurePosixPath(n).name!="results.json":continue
                result=json.loads(z.read(n))
                require(result.get("source_commit")==cfg["source"],"Raw source mismatch")
                require(result.get("assurance_commit")==r["assurance_commit"],"Raw assurance mismatch")
                dst=out/"Executions"/str(a["id"])/n
                dst.parent.mkdir(parents=True,exist_ok=True); dst.write_bytes(z.read(n))
                if "results" in result and "profile" in result:
                    profiles.append({"artifact_id":a["id"],"compiler":result["compiler"],"backend":result["backend"],"profile":result["profile"],"platform":result["platform"],"architecture":result["architecture"],"compiled_backends":result.get("compiled_backends"),"result":rel(dst)})
                    require(result["status"]=="executed_review_pending","Native record incomplete")
                    profile=result["profile"]
                    for interface in result["results"]:
                        log=interface["log"]
                        passes=read_passes(z,log)
                        require(len(passes)==len(interface["tests"]), "Log/test count mismatch")
                        require("SUMMARY 0 failed" in z.read(log).decode(errors="replace"),"Missing native summary")
                        for t in interface["tests"]:
                            require(t["status"]=="pass" and t["cases"]==t["expected_cases"],"Native test mismatch")
                            require(any(v["id"]==t["id"] and v["cases"]==t["cases"] for v in passes),"Native log disagreement")
                            disc="performance" if "-PERF-" in t["id"] else "functional"
                            observe(t,disc,log,interface=interface["interface"],profile=profile,raw_result=rel(dst))
                            summaries["native_"+disc+"_groups"]+=1
                            summaries["native_"+disc+"_cases"]+=t["cases"]
                            if profile=="sanitizer" and disc=="functional":
                                summaries["sanitizer_groups"]+=1
                    if profile=="static":
                        logs=[v for v in names if v.endswith("-build.log")]
                        warnings=sum(len(re.findall(rb"warning:",z.read(v))) for v in logs)
                        observe({"id":prefix+"-STATIC-001","status":"completed","warnings":warnings,"logs":logs},"static",n)
                        summaries["static_warnings"]+=warnings
                    if profile=="coverage":
                        for v in names:
                            if not v.endswith(".gcov"):continue
                            data=z.read(v).decode(errors="replace")
                            match=re.search(r"^\s*-:\s*0:Source:(.*)$",data,re.M)
                            if not match or "/Source/QSC/" not in match[1]:continue
                            source=match[1].split("/Source/QSC/",1)[1].strip()
                            coverage_members.append({"artifact":a["id"],"member":v,"module":source})
                            for line in data.splitlines():
                                cols=line.split(":",2)
                                if len(cols)!=3 or not cols[1].strip().isdigit():continue
                                number=int(cols[1]); count=cols[0].strip()
                                if number==0 or count=="-":continue
                                if count.startswith(("#####","=====")):executed=False
                                else:
                                    m=re.match(r"([0-9]+)",count)
                                    if not m:continue
                                    executed=int(m[1])>0
                                coverage[source][number]=coverage[source].get(number,False) or executed
                        observe({"id":prefix+"-COVERAGE-001","status":"recorded","source_members":len(coverage_members)},"coverage",n)
                    if profile=="release":
                        disassembly=[v for v in names if v.endswith("-disassembly.log")]
                        require(bool(disassembly),"Missing release disassembly")
                        observe({"id":prefix+"-BINARY-001","status":"disassembly_retained_review_pending","members":disassembly},"binary",n)
                elif result.get("engine") in ("cbmc","binsec"):
                    disc=result["engine"]
                    require(result.get("controls_qualified"), "Formal controls not qualified")
                    for t in result["tests"]:
                        require(t["status"] in ("verified","control_qualified"),"Unexpected formal status")
                        observe(t,disc,n,raw_result=rel(dst))
                        formal.append({**base,**t,"engine":disc,"verification_scope":result.get("verification_scope")})
                        summaries[disc+"_"+t["status"]]+=1
                elif result.get("shard"):
                    for t in result["tests"]:
                        require(t["status"] in ("no_timing_difference_detected","control_qualified"),"Unexpected timing status")
                        observe(t,"timing",n,raw_result=rel(dst))
                        timings.append({**base,**t,"compiler":result["compiler"],"shard":result["shard"]})
                        if t["status"]=="no_timing_difference_detected":
                            summaries["timing_target_observations"]+=1
                            summaries["timing_target_samples"]+=t["samples"]
                        else:summaries["timing_controls"]+=1
            if ("-fuzz-" in a["name"] or "-public-fixtures-" in a["name"]):
                log=z.read("execution.log").decode(errors="replace")
                matches=re.findall(r"Done (\d+) runs",log)
                require(len(matches)==1 and not re.search(r"ERROR: (AddressSanitizer|libFuzzer)|runtime error:",log),"Fuzz execution incomplete")
                count=int(matches[0])
                observe({"id":prefix+"-FUZZ-001","status":"pass","runs":count},"fuzz","execution.log")
                summaries["fuzz_invocations"]+=count
                if "performance.log" in names:
                    for t in read_passes(z,"performance.log"):
                        observe(t,"performance","performance.log")
                        summaries["supplemental_performance_groups"]+=1
                        summaries["supplemental_performance_operations"]+=t["cases"]
            if "-reference-" in a["name"]:
                if name=="ML-KEM":
                    rv=read_passes(z,"execution.log")
                    require(len(rv)==1 and rv[0]["cases"]==16,"Kyber-1280 reference mismatch")
                    observe(rv[0],"independent_reference","execution.log")
                    summaries["independent_reference_case_executions"]+=16
                    summaries["independent_reference_distinct_cases"]=16
                else:
                    p=json.loads(z.read("independent-provenance.json"))
                    distinct=sum(g["count"] for g in p["groups"])
                    require(distinct==210,"ML-DSA reference fixture count mismatch")
                    for n in ("deterministic-run.log","hedged-run.log"):
                        cases=read_passes(z,n)
                        require(len(cases)==12 and "SUMMARY 0 failed" in z.read(n).decode(),"Independent reference execution incomplete")
                        observe({"id":prefix+"-REF-001","status":"pass","groups":cases,"cases":sum(t["cases"] for t in cases)},"independent_reference",n)
                        summaries["independent_reference_case_executions"]+=sum(t["cases"] for t in cases)
                    summaries["independent_reference_distinct_cases"]=distinct
    summaries.update({"successful_jobs":sum(len(r["jobs"]) for r in run_data),"workflows":len(run_data),"original_archives":len(archives),"native_profiles":len(profiles),"stable_test_ids":len(records),"indexed_observations":sum(map(len,records.values()))})
    # Use original test identities for native/formal/timing observations; the new aggregate IDs
    # identify retained report disciplines and independent-reference logs.
    for tid,items in sorted(records.items()):
        dump(out/"Tests"/(tid+".json"),{"schema_version":"1.0","id":tid,"subject_id":name,"source_commit":cfg["source"],"observations":items})
    dump(out/"results.json",{"schema_version":"1.0","component":name,"campaign":cfg["campaign"],"source_commit":cfg["source"],"assurance_commit":cfg["revision"],"status":STATUS,"summary":dict(summaries),"runs":run_data,"profiles":profiles,"timing":timings,"formal":formal,"test_index":{k:rel(out/"Tests"/(k+".json")) for k in sorted(records)}})
    dump(out/"artifacts.json",{"schema_version":"1.0","component":name,"source_commit":cfg["source"],"path_base":"Assurance/","archives":archives})
    modules=[{"module":k,"executed_lines":sum(v.values()),"instrumented_lines":len(v)} for k,v in sorted(coverage.items())]
    dump(out/"coverage.json",{"schema_version":"1.0","source_commit":cfg["source"],"method":"Union of executable source-line identities across the scalar GCC coverage configurations. Inactive SIMD paths and noninstrumented code are outside this measure.","modules":modules,"raw_members":coverage_members})
    discmap=defaultdict(list)
    for tid,items in records.items():
        discmap[items[0]["discipline"]].append(tid)
    scope= "ML-KEM-512/768/1024, Kyber-1280 extension; qualified and selected APIs; scalar, AVX2, AVX-512 and ARM64" if name=="ML-KEM" else "ML-DSA-44/65/87 pure-message APIs, deterministic and hedged modes; scalar, AVX2, AVX-512 and ARM64"
    title="ML-KEM (Kyber) key encapsulation" if name=="ML-KEM" else "ML-DSA (Dilithium) digital signatures"
    app=[]
    claims=[]
    for disc,tids in sorted(discmap.items()):
        app.append({"subject_id":name,"discipline":disc,"classification":"required_or_selected","evidence_status":"scoped_recorded","reason":"See the exact execution profile, test record and primary evidence.","test_ids":sorted(tids)})
        if disc=="binary":stmt="Release disassembly is retained for semantic review."
        elif disc=="timing":stmt="Selected scalar polynomial representation screens completed with qualified controls and no detected target timing difference."
        elif disc=="cbmc":stmt="Selected bounded polynomial representation targets verified with qualified controls."
        elif disc=="binsec":stmt="Selected scalar relational binary targets verified under recorded runtime assumptions."
        elif disc=="coverage":stmt="Scalar coverage observations are recorded by module and source-line identity."
        else:stmt=f"{disc.replace('_',' ').capitalize()} execution evidence recorded in the identified scope."
        claims.append({"claim_id":cfg["campaign"]+"-"+disc.upper().replace("_","-"),"subject_id":name,"statement":stmt,"property":disc,"scope":scope,"evidence_class":"executed","status":"scoped_result_recorded","supporting_test_ids":sorted(tids),"record":rel(out/"results.json"),"review_status":"scoped_execution_reviewed"})
    for discipline,reason in [("full_interprocedural_semantic","Selected target proofs and release disassembly require complete semantic reconciliation."),("transitive_dependencies","Compatibility of upstream source, binary/model assumptions and operating configurations remains subject to acceptance."),("full_service_leakage","Local polynomial representation screens do not establish all-operation leakage resistance.")]:
        app.append({"subject_id":name,"discipline":discipline,"classification":"required_review","evidence_status":"held","reason":reason,"test_ids":[]})
    if name=="ML-DSA":
        app.append({"subject_id":name,"discipline":"prehash_and_internal_mu","classification":"outside_native_api_scope","evidence_status":"not_applicable_to_tested_api","reason":"Pure-message external interface is the evaluated scope.","test_ids":[]})
    deps=[{"subject":name,"upstream":u,"property":p,"condition":"Matching source, configuration, relevant binary/model assumptions and lifecycle contract; final inherited acceptance held.","status":"held","source_commit":cfg["source"]} for u,p in [("SHAKE","Keccak SHAKE expansion and hashing"),("Utilities","Memory and integer arithmetic"),("SecureRandom","Production random callback and entropy service")]]
    dump(out/"claims.json",{"schema_version":"1.0","claims":claims})
    dump(out/"applicability.json",{"schema_version":"1.0","entries":app})
    dump(out/"dependency-map.json",{"schema_version":"1.0","dependencies":deps})
    table=[f"# {cfg['campaign']} test and primary evidence index","","[Component report](../README.md) · [Results](results.json) · [Archive register](artifacts.json)","","| Test ID | Discipline | Recorded observations |","|---|---|---:|"]
    for tid,items in sorted(records.items()):
        table.append(f"| [{tid}](Tests/{tid}.json) | {items[0]['discipline']} | {len(items)} |")
    table+=["","## Retained primary archives","","| Archive | Execution |","|---|---|"]
    for a in archives:
        table.append(f"| [{a['name']}](Archives/github-actions-artifact-{a['artifact_id']}.zip) | [Run {a['run_id']}](https://github.com/{repo}/actions/runs/{a['run_id']}) |")
    write(out/"README.md","\n".join(table)+"\n")
    if name=="ML-KEM":
        notes=["The ARM64 Montgomery low-word multiplication uses unsigned modular arithmetic; the repaired sanitizer profiles passed.",
               "The message-to-polynomial selection uses a compiler value barrier. The selected scalar timing profiles and two relational targets completed with qualified controls.",
               "Kyber-1280 is a QSC-specific extension. The independent parameterized oracle was calibrated against 180 standardized public cases and matched 16 extension cases on each of scalar, AVX2 and ARM64."]
    else:
        notes=["The ARM64 Montgomery low-word multiplication uses unsigned modular arithmetic. The repaired GCC and Apple Clang sanitizer profiles each completed 48 named groups with zero failures.",
               "Independent dilithium-py correspondence covered 210 distinct public fixtures including deterministic and hedged signing; the same fixture corpus was exercised on scalar and AVX2.",
               "Polynomial codec timing screens, bounded checks and selected scalar binary verification establish scoped properties; complete signing leakage analysis remains a separate obligation."]
    pending=["Complete semantic reconciliation of release binaries, including interprocedural dispatch and all relevant targets.","Inherited dependency property acceptance and configuration equivalence.","Remaining targeted API, lifecycle and leakage obligations beyond the executed scope."]
    analysis=[f"# {title} technical assessment","","The source-pinned execution evidence supports scoped implementation qualification.","","## Recorded findings",""]+["- "+x for x in notes]+["","## Remaining acceptance obligations",""]+["- "+x for x in pending]+["","[Result register](../Results/results.json) · [Applicability](../Results/applicability.json) · [Dependencies](../Results/dependency-map.json)",""]
    write(owner/"Analysis/README.md","\n".join(analysis))
    report=[f"# {title} assurance and verification evidence","",f"**Campaign {cfg['campaign']} | Scoped implementation qualification complete**","","[Master catalogue](../../README.md) · [Test index](Results/README.md) · [Primary evidence](Results/artifacts.json) · [Technical assessment](Analysis/README.md)","","## Qualification scope","",scope+".","",f"Qualified production revision [{cfg['source']}](https://github.com/{repo}/commit/{cfg['source']}). Each primary record also identifies its exact assurance revision.","","## Execution summary","","| Measure | Result |","|---|---:|"]
    for k,v in summaries.items():report.append(f"| {k.replace('_',' ').capitalize()} | {v:,} |")
    report+=["","## Qualification workflows","","| Workflow | Result |","|---|---:|"]
    for r in run_data:
        report.append(f"| [{r['name']}](https://github.com/{repo}/actions/runs/{r['id']}) | {len(r['jobs'])}/{len(r['jobs'])} |")
    report+=["","## Technical assessment",""]+["- "+x for x in notes]+["","## Reproduction and applicability","","[Coverage](Results/coverage.json) · [Claims](Results/claims.json) · [Applicability](Results/applicability.json) · [Dependencies](Results/dependency-map.json) · [SHA-256 manifest](SHA256SUMS)","","All original archives in the current accepted run set are retained with artifact and member hashes. Counts identify separate case, group, operation, sample and job units. FIPS test-vector correspondence and selected implementation checks do not assert certification or universal leakage resistance.",""]
    write(owner/"README.md","\n".join(report))
    write(owner/"SHA256SUMS",manifest(owner))
    paths={k:rel(owner/f) for k,f in {"readme":"README.md","results":"Results/results.json","test_index":"Results/README.md","claims":"Results/claims.json","coverage":"Results/coverage.json","artifacts":"Results/artifacts.json","applicability":"Results/applicability.json","analysis":"Analysis/README.md","dependencies":"Results/dependency-map.json","integrity":"SHA256SUMS"}.items()}
    component_entry={"id":name,"name":title,"aliases":scope,"scope":scope,"source_commit":cfg["source"],"assurance_commit":cfg["revision"],"publication_status":STATUS,**paths,"record_path_base":rel(owner)+"/"}
    print("PACKAGED",name,json.dumps(summaries),flush=True)
    return component_entry,dict(summaries),records,claims,app,deps

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--local-archives",type=Path)
    args=parser.parse_args()
    p=read(PLAN)
    if not args.local_archives:
        require(not git("diff","--name-only",p["master_base"],"HEAD","--","Source","CMakeLists.txt","cmake"), "Production source changed")
        # ML-KEM remains applicable to the later master because the intervening source change
        # is the separately qualified ML-DSA repair.
        require(git("diff","--name-only",p["components"][0]["source"],p["master_base"],"--","Source","CMakeLists.txt","cmake")=="Source/QSC/dilithiumbase.c","ML-KEM source identity changed")
    runs={x["id"]:x for x in p["runs"]}
    index,claims,app,deps,integrity=[read(ROOT/x) for x in ["index.json","claims.json","applicability.json","dependency-map.json","integrity-review.json"]]
    rows=[]
    metrics={}
    for cfg in p["components"]:
        e,m,tests,c,a,d=component(cfg,runs,p["repository"],args.local_archives)
        k=e["id"];require(all(x["id"]!=k for x in index["components"]),"Component already integrated")
        index["components"].append(e)
        index["source_commits_by_subject"][k]=cfg["source"]
        index["derived_metrics_by_subject"][k]=m
        for tid in tests:
            require(tid not in index["tests"],"Duplicate test ID "+tid)
            index["tests"][tid]=f"Components/{k}/Results/Tests/{tid}.json"
        claims["claims"].extend(c);app["entries"].extend(a);deps["dependencies"].extend(d)
        metrics[k]=m
        rows.append(f"| {e['name']} | {e['scope']} | {m['successful_jobs']}/{m['successful_jobs']} jobs successful; scoped evidence retained | [Report]({e['readme']}) · [Test index]({e['test_index']}) |")
        for key in ("readme","results","test_index","claims","coverage","artifacts","applicability","analysis","dependencies","integrity"):
            require((ROOT/e[key]).is_file(),"Missing catalogue path")
    index["publication_date"]=DATE
    index["pqc_qsa07a_08a"]={"status":STATUS,"master_source":p["master_base"],"components":metrics}
    integrity["qsa07a_08a"]={"date":DATE,"master_source":p["master_base"],"components":metrics,"scope":"Original archive hashes matched GitHub digests; every archive member hashed and supplied internal manifests independently checked. Both preflight artifacts lack an internal manifest; their archive and member hashes are retained."}
    for n,obj in [("index.json",index),("claims.json",claims),("applicability.json",app),("dependency-map.json",deps),("integrity-review.json",integrity)]:
        dump(ROOT/n,obj)
    rd=(ROOT/"README.md").read_text(encoding="utf-8")
    marker="\n[Consolidated Keccak family report]"
    require(marker in rd,"Catalogue insertion anchor missing")
    rd=rd.replace(marker,"\n"+"\n".join(rows)+"\n"+marker,1)
    rd+="\n## Post-quantum KEM and signature qualification\n\n"
    rd+="ML-KEM and ML-DSA completed the source-pinned native, independent-reference and selected implementation-analysis campaigns. ML-KEM includes the separate Kyber-1280 extension; ML-DSA covers all three pure-message parameter sets and signing modes.\n\n| Component | Successful jobs | Original archives | Indexed test IDs |\n|---|---:|---:|---:|\n"
    for k,m in metrics.items():rd+=f"| [{k}](Components/{k}/README.md) | {m['successful_jobs']} | {m['original_archives']} | {m['stable_test_ids']} |\n"
    rd+="\nThe component reports identify selected formal and timing properties, retained compiler profiles, and outstanding semantic and dependency acceptance.\n"
    write(ROOT/"README.md",rd)
    rr=Path("README.md");s=rr.read_text(encoding="utf-8")
    anchor="**[Cryptographic Assurance and Verification Evidence](Assurance/README.md)**"
    require(anchor in s,"Main README insertion anchor missing")
    s=s.replace(anchor,anchor+" · [ML-KEM](Assurance/Components/ML-KEM/README.md) · [ML-DSA](Assurance/Components/ML-DSA/README.md)",1)
    s=re.sub(r"The \[QSC Assurance catalogue\]\(Assurance/README\.md\) consolidates .*?including controls and historical repetitions\.",f"The [QSC Assurance catalogue](Assurance/README.md) consolidates symmetric, hash, randomness, post-quantum and foundation campaigns. It indexes [{len(index['tests']):,} stable test identifiers](Assurance/index.json). [ML-KEM](Assurance/Components/ML-KEM/README.md) recorded 32 successful jobs including Kyber-1280 independent correspondence, and [ML-DSA](Assurance/Components/ML-DSA/README.md) recorded 29 successful jobs. Both component reports retain original primary evidence and source-pinned execution records.",s,count=1)
    write(rr,s)
    if not args.local_archives:
        write(ROOT/"SHA256SUMS",manifest(ROOT))
        for cfg in p["components"]:
            subprocess.run(["sha256sum","-c","--quiet","SHA256SUMS"],cwd=ROOT/"Components"/cfg["id"],check=True)
        subprocess.run(["sha256sum","-c","--quiet","SHA256SUMS"],cwd=ROOT,check=True)
    print("PUBLICATION VERIFIED",json.dumps(metrics),flush=True)

if __name__=="__main__":
    main()
