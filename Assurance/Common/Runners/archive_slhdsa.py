"""Reconcile retained QSA-08B execution evidence and publish the component catalogue."""
import argparse
import collections
import json
import re
import subprocess
import zipfile
from pathlib import Path
from archive_pqc import ROOT, archive, dump, git, hash_bytes, manifest, read, rel, require, safe, write

OWNER = ROOT / "Components/SLH-DSA"
OUT = OWNER / "Results"
SUBJECT = "SLH-DSA"
STATUS = "scoped_evidence_integrated_final_acceptance_held"
SCOPE = "SLH-DSA SHAKE six FIPS 205 parameter sets; QRCS SHAKE-512s extension and four selected compatibility profiles; native scalar, AVX2, AVX-512 and ARM64"
REPO = "QRCS-CORP/QSC"

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--local-archives",type=Path)
    args=parser.parse_args()
    p=read(OWNER/"Configurations/publication.json")
    if not args.local_archives:
        require(git("rev-parse","origin/master")==p["master"],"Master advanced; reconcile before publication")
        subprocess.run(["git","diff","--exit-code",p["base"],"HEAD","--","Source","CMakeLists.txt","cmake"],check=True)
    runs={r["id"]:r for r in p["runs"]}
    base=p["base"]
    revision=runs[49933030369]["revision"]
    m=collections.Counter()
    records=collections.defaultdict(list)
    profiles=[]
    timing=[]
    formal=[]
    artifacts=[]
    executions=[]
    coverage=collections.defaultdict(lambda:[set(),set()])
    parameter_cases=collections.Counter()
    fixture_hash=None
    for a in sorted(p["artifacts"],key=lambda a:("fixtures" not in a["name"],a["name"])):
        aid=a["id"]
        run=runs[a["workflow_run"]["id"]]
        require(a["workflow_run"]["head_sha"]==run["revision"],"Artifact revision mismatch")
        path=archive(a,OWNER,REPO,args.local_archives)
        superseded=aid==17048968926
        selection="superseded_host_preflight" if superseded else "current"
        m["original_archives"]+=1
        if superseded:
            m["superseded_host_preflights"]+=1
        else:
            m["accepted_archives"]+=1
        with zipfile.ZipFile(path) as z:
            names=[n for n in z.namelist() if not n.endswith("/")]
            require(len(names)==len(set(names)) and all(safe(n) for n in names),"Unsafe member paths")
            hashes={n:hash_bytes(z.read(n)) for n in names}
            m["archive_members_hashed"]+=len(hashes)
            manifests=[n for n in names if n.endswith("SHA256SUMS")]
            require(len(manifests)==1,"Missing or ambiguous internal manifest")
            mf=manifests[0]; prefix=mf[:-len("SHA256SUMS")]
            covered=set()
            for line in z.read(mf).decode("utf-8-sig").splitlines():
                digest,name=line.split(maxsplit=1)
                name=prefix+name.removeprefix("*").removeprefix("./")
                require(name not in covered and hashes.get(name)==digest,"Internal manifest mismatch")
                covered.add(name)
            outside=set(hashes)-covered-{mf}
            require(all(n.startswith(("qsa-cbmc-tools/","qsa-binsec-tools/")) for n in outside),"Unexpected unmanifested members")
            m["internal_manifest_entries_verified"]+=len(covered)
            m["external_tool_inventory_members_hashed"]+=len(outside)
            artifacts.append({"artifact_id":aid,"name":a["name"],"run_id":run["id"],"assurance_commit":run["revision"],"selection":selection,"path":rel(path),"size_in_bytes":a["size_in_bytes"],"sha256":a["digest"].removeprefix("sha256:"),"members":hashes,"internal_manifest":mf,"internal_manifest_entries_verified":len(covered),"separately_hashed_tool_inventory":sorted(outside)})
            epath=OUT/"Executions"/f"{aid}.json"
            ref={"artifact_id":aid,"run_id":run["id"],"assurance_commit":run["revision"],"archive":rel(path),"execution_record":rel(epath),"selection":selection}
            def observe(t,discipline,member,**kw):
                records[t["id"]].append({**ref,**t,"discipline":discipline,"member":member,**kw})
            if "fixtures" in a["name"]:
                fixture=json.loads(z.read("fixture-provenance.json"))
                fixture_hash=hashes["fixture-provenance.json"]
                require(fixture["revision"]=="c719d09ba78c58c8a2083f0967c23fafb2e088bc","Fixture provenance changed")
                for param,ops in fixture["fixtures"].items():
                    for op,c in ops.items():
                        require(hashes[f"{param}/{op}.bin"]==c["sha256"],"Fixture digest mismatch")
                        m["distinct_public_fixtures"]+=c["count"]
                m["excluded_fixture_groups"]=len(fixture["exclusions"])
                dump(OUT/"fixture-provenance.json",fixture)
                r={"status":"fixture_preflight_reviewed","fixture_provenance":rel(OUT/"fixture-provenance.json"),"fixture_count":m["distinct_public_fixtures"]}
            elif "fuzz-" in a["name"]:
                require(z.read("source-commit.txt").decode().strip()==base and z.read("assurance-commit.txt").decode().strip()==run["revision"],"Fuzz provenance mismatch")
                log=z.read("execution.log").decode(errors="replace")
                count=re.findall(r"Done (\d+) runs",log)
                require(count==["2000"] and not re.search(r"ERROR: (AddressSanitizer|libFuzzer)|runtime error:",log),"Fuzz record not accepted")
                backend=a["name"].split("-")[2]
                t={"id":"QSA-SLHDSA-FUZZ-001","status":"pass","runs":int(count[0]),"backend":backend}
                observe(t,"fuzz","execution.log")
                m["fuzz_invocations"]+=int(count[0])
                r={"status":"executed_reviewed","tests":[t],"source_commit":base,"assurance_commit":run["revision"]}
            else:
                n=next(n for n in names if n=="results.json" or n.endswith("/results.json"))
                r=json.loads(z.read(n))
                require(r["source_commit"]==base and r["assurance_commit"]==run["revision"],"Result provenance mismatch")
                if superseded:
                    require(r["status"]=="incomplete" and r["error"]=="Requested CPU features unavailable" and not r["results"],"Unexpected superseded result")
                elif "results" in r:
                    require(r["status"]=="executed_review_pending" and hashes["fixture-provenance.json"]==fixture_hash,"Native result or fixture mismatch")
                    profile=r["profile"]
                    m["native_profiles"]+=1
                    m[profile+"_profiles"]+=1
                    for c in r["results"]:
                        label=c["interface"]; member=c["log"]
                        log=z.read(member).decode(errors="replace")
                        observed={i:int(q) for i,q in re.findall(r"^PASS (QSA-SLHDSA-[\w-]+) (\d+)\s*$",log,re.M)}
                        require("SUMMARY 0 failed" in log and not re.search(r"^FAIL\b|ERROR: AddressSanitizer|runtime error:",log,re.M),"Failing native log")
                        require(hashes[c["binary"].replace(chr(92),"/")]==c["binary_sha256"] and len(observed)==len(c["tests"]),"Binary or group mismatch")
                        m["successful_builds"]+=1;m[profile+"_builds"]+=1
                        for t in c["tests"]:
                            require(t["status"]=="pass" and observed.get(t["id"])==t["cases"],"Native result/log conflict")
                            observe(t,"functional",member,compiler=r["compiler"],backend=r["backend"],profile=profile,interface=label,binary_sha256=c["binary_sha256"])
                            m["native_functional_groups"]+=1;m["native_functional_cases"]+=t["cases"]
                            m[profile+"_groups"]+=1;m[profile+"_cases"]+=t["cases"]
                            if "FIXTURES" in t["id"] or "ACVP-KEYGEN" in t["id"]:
                                m["public_fixture_executions"]+=t["cases"]
                                parameter_cases[label]+=t["cases"]
                        m["policy_rejection_executions"]+=len(c["policy_rejections"])
                    if profile=="static":
                        m["static_warnings"]+=sum(len(re.findall(rb"warning:",z.read(n),re.I)) for n in names if n.endswith("-build.log"))
                    if profile=="coverage":
                        for n in names:
                            if n.endswith(".gcov"):
                                lines=z.read(n).decode().splitlines()
                                src=lines[0].split("Source:")[-1].rsplit("/",1)[-1]
                                for line in lines:
                                    q=line.split(":",2)
                                    if len(q)<3 or not q[1].strip().isdigit():continue
                                    count=q[0].strip(); number=int(q[1])
                                    if number>0 and count!="-":
                                        coverage[src][0].add(number)
                                        if re.match(r"\d",count): coverage[src][1].add(number)
                    if profile=="release":
                        m["release_disassembly_logs"]+=sum(n.endswith("-disassembly.log") for n in names)
                    profiles.append({"compiler":r["compiler"],"backend":r["backend"],"profile":profile,"builds":len(r["results"]),**ref})
                elif r.get("shard"):
                    require(r["status"]=="screening_completed" and len(r["tests"])==4,"Incomplete timing")
                    for t in r["tests"]:
                        require(t["status"] in ("control_qualified","no_timing_difference_detected"),"Timing qualification incomplete")
                        require(t["trace"] in hashes,"Timing trace missing")
                        observe(t,"timing",t["trace"],compiler=r["compiler"])
                        timing.append({**ref,**t,"compiler":r["compiler"]})
                        if t["status"]=="control_qualified":m["timing_controls"]+=1
                        else:
                            m["timing_target_observations"]+=1;m["timing_target_samples"]+=t["samples"]
                elif r.get("engine"):
                    require(r["status"]=="verified" and r["controls_qualified"],"Formal qualification incomplete")
                    for t in r["tests"]:
                        require(t["status"] in ("verified","control_qualified"),"Unexpected formal status")
                        member=n.rsplit("/",1)[0]+"/"+t["log"]
                        require(member in hashes,"Missing solver log")
                        observe(t,r["engine"],member)
                        formal.append({**ref,**t,"engine":r["engine"],"version":r["engine_version_requested"],"scope":r["verification_scope"]})
                        m[r["engine"]+"_"+t["status"]]+=1
                else:raise RuntimeError("Unrecognized primary record")
            dump(epath,{**r,**ref})
            executions.append(ref)
    m.update({"successful_jobs":29,"workflows":3,"stable_test_ids":len(records),"indexed_observations":sum(map(len,records.values()))})
    expect={"original_archives":30,"accepted_archives":29,"superseded_host_preflights":1,"native_profiles":20,"release_profiles":10,"sanitizer_profiles":8,"static_profiles":1,"coverage_profiles":1,"successful_builds":167,"native_functional_groups":694,"native_functional_cases":2394,"sanitizer_groups":250,"sanitizer_cases":930,"public_fixture_executions":2060,"distinct_public_fixtures":103,"policy_rejection_executions":440,"static_warnings":0,"fuzz_invocations":4000,"timing_target_observations":8,"timing_target_samples":8398152,"timing_controls":8,"cbmc_verified":2,"cbmc_control_qualified":2,"binsec_verified":1,"binsec_control_qualified":2,"external_tool_inventory_members_hashed":4,"stable_test_ids":52,"indexed_observations":719}
    require(all(m[k]==v for k,v in expect.items()),f"Aggregate mismatch: {m}")
    cov={k:{"executable_lines":len(a),"covered_lines":len(b),"executable_line_ids":sorted(a),"covered_line_ids":sorted(b)} for k,(a,b) in sorted(coverage.items())}
    dump(OUT/"coverage.json",{"schema_version":"1.0","scope":"Union of executable source-line identities across six scalar coverage builds; not inactive branches or full dependency coverage.","modules":cov})
    test_index={tid:rel(OUT/"Tests"/(tid+".json")) for tid in sorted(records)}
    for tid,obs in sorted(records.items()):
        dump(OUT/"Tests"/(tid+".json"),{"schema_version":"1.0","id":tid,"subject_id":SUBJECT,"source_commit":base,"observations":obs})
    dump(OUT/"results.json",{"schema_version":"1.0","component":SUBJECT,"campaign":"QSA-08B","source_commit":base,"assurance_commit":revision,"status":STATUS,"summary":m,"runs":list(runs.values()),"profiles":profiles,"timing":timing,"formal":formal,"fixture_executions_by_interface":parameter_cases,"executions":executions,"test_index":test_index})
    dump(OUT/"artifacts.json",{"schema_version":"1.0","component":SUBJECT,"artifacts":artifacts})
    claims=[]
    for disc,statement in {"functional":"Native public-fixture correspondence, policy rejection and lifecycle groups completed in the recorded configurations.","timing":"Selected scalar keyed-hash timing screens completed with qualified controls and no detected target difference.","cbmc":"Two bounded address-field and copy contracts verified with qualified controls.","binsec":"Selected scalar address serialization relational target verified under recorded synthetic model assumptions.","fuzz":"Instrumented scalar and AVX2 verification mutation invocations completed."}.items():
        claims.append({"claim_id":"QSA-08B-"+disc.upper(),"subject_id":SUBJECT,"statement":statement,"property":disc,"scope":SCOPE,"evidence_class":"executed","status":"scoped_result_recorded","supporting_test_ids":[tid for tid,v in sorted(records.items()) if any(t["discipline"]==disc for t in v)],"record":rel(OUT/"results.json"),"review_status":"scoped_execution_reviewed"})
    pending={"full_interprocedural_semantic":"Complete release binary semantic reconciliation, including all relevant dispatch and target paths.","full_service_leakage":"Selected hash and address screens do not establish whole-signing leakage resistance.","transitive_dependencies":"Accept inherited properties for matching source, configuration and relevant models.","broader_api_lifecycle_and_faults":"Extend exercised API and lifecycle coverage and platform-native fault qualification.","independent_reference_execution":"Independent implementation execution and full public corpus correspondence remain separate obligations."}
    app=[{"subject_id":SUBJECT,"discipline":k,"classification":"required_review","evidence_status":"held","reason":v,"test_ids":[]} for k,v in pending.items()]
    app+=[{"subject_id":SUBJECT,"discipline":"native_and_selected_extended_analysis","classification":"in_scope","evidence_status":"executed_reviewed","reason":"Recorded native, timing, formal and mutation executions completed.","test_ids":sorted(records)}]
    deps=[{"subject":SUBJECT,"upstream":up,"property":prop,"condition":"Matching source, configuration and relevant binary/model assumptions; inherited acceptance held.","status":"held","source_commit":base} for up,prop in (("Keccak","SHAKE"),("SHA2","Prehash"),("SecureRandom","Random callback service"),("IntUtils","Integer and conversion primitives"),("MemUtils","Memory operations"))]
    for name,value in (("claims",{"claims":claims}),("applicability",{"entries":app}),("dependency-map",{"dependencies":deps})):
        dump(OUT/(name+".json"),{"schema_version":"1.0",**value})
    write(OUT/"README.md","# SLH-DSA test index\n\n| Test identifier | Observations |\n|---|---:|\n"+"".join(f"| [{tid}](Tests/{tid}.json) | {len(obs)} |\n" for tid,obs in sorted(records.items()))+"\n[Result register](results.json) · [Archive register](artifacts.json) · [Coverage](coverage.json) · [Execution records](Executions/)\n")
    write(OWNER/"Analysis/README.md","# SLH-DSA technical assessment\n\nThe recorded native executions establish scoped public-fixture correspondence, expected policy rejection and API lifecycle outcomes. Selected address contracts, relational serialization and keyed-hash timing screening establish local properties under recorded assumptions; the 512s extension and selected compatibility configurations are not FIPS 205 fixtures.\n\n## Remaining acceptance obligations\n\n"+"".join("- "+v+"\n" for v in pending.values())+"\n[Results](../Results/results.json) · [Applicability](../Results/applicability.json) · [Dependencies](../Results/dependency-map.json)\n")
    report=(OWNER/"README.md").read_text()
    for k,v in m.items():report=report.replace("@"+k.upper()+"@",f"{v:,}")
    require(not re.search(r"@[A-Z_]+@",report),"Unresolved report placeholder")
    write(OWNER/"README.md",report)
    write(OWNER/"SHA256SUMS",manifest(OWNER))
    paths={k:rel(OWNER/f) for k,f in {"readme":"README.md","results":"Results/results.json","test_index":"Results/README.md","claims":"Results/claims.json","coverage":"Results/coverage.json","artifacts":"Results/artifacts.json","applicability":"Results/applicability.json","analysis":"Analysis/README.md","dependencies":"Results/dependency-map.json","integrity":"SHA256SUMS"}.items()}
    index,mc,ma,md,integ=[read(ROOT/n) for n in ("index.json","claims.json","applicability.json","dependency-map.json","integrity-review.json")]
    require(all(c["id"]!=SUBJECT for c in index["components"]),"SLH-DSA already integrated")
    index["components"].append({"id":SUBJECT,"name":"SLH-DSA digital signatures","aliases":"SLH-DSA SHAKE; SPHINCS+ compatibility","scope":SCOPE,"source_commit":base,"assurance_commit":revision,"publication_status":STATUS,"record_path_base":rel(OWNER)+"/",**paths})
    index["source_commits_by_subject"][SUBJECT]=base;index["derived_metrics_by_subject"][SUBJECT]=m
    for tid,path in test_index.items():
        require(tid not in index["tests"],"Duplicate stable test identifier")
        index["tests"][tid]=path
    index["pqc_qsa08b"]={"status":STATUS,"master_source":p["master"],"components":{SUBJECT:m}}
    index["publication_date"]="2026-12-16"
    mc["claims"].extend(claims);ma["entries"].extend(app);md["dependencies"].extend(deps)
    integ["qsa08b"]={"date":"2026-12-16","master_source":p["master"],"components":{SUBJECT:m},"scope":"Original archive digests and sizes matched; archive members hashed, internal entries verified, and four solver tool-inventory members independently hashed. Superseded host preflight retained separately."}
    for n,v in zip(("index.json","claims.json","applicability.json","dependency-map.json","integrity-review.json"),(index,mc,ma,md,integ)):dump(ROOT/n,v)
    rd=(ROOT/"README.md").read_text();lines=rd.splitlines()
    pos=next(i for i,l in enumerate(lines) if l.startswith("| FrodoKEM key encapsulation"))
    lines.insert(pos+1,"| SLH-DSA digital signatures | "+SCOPE+" | 29/29 jobs successful; scoped evidence retained | [Report](Components/SLH-DSA/README.md) · [Test index](Components/SLH-DSA/Results/README.md) |")
    rd="\n".join(lines)+"\n\n### SLH-DSA qualification (QSA-08B)\n\n[SLH-DSA](Components/SLH-DSA/README.md) recorded 29 successful jobs; 694 native groups and 2,394 native case executions; 103 distinct public fixtures and 2,060 fixture executions, selected timing and formal observations, and 4,000 instrumented verification mutations. Extended semantic and inherited dependency acceptance remain held.\n"
    write(ROOT/"README.md",rd)
    rr=Path("README.md");s=rr.read_text()
    anchor="[FrodoKEM](Assurance/Components/FrodoKEM/README.md)"
    require(anchor in s,"Main README anchor missing")
    s=s.replace(anchor,anchor+" · [SLH-DSA](Assurance/Components/SLH-DSA/README.md)",1)
    s,n=re.subn(r"\[[\d,]+ stable test identifiers\]\(Assurance/index\.json\)",f"[{len(index['tests']):,} stable test identifiers](Assurance/index.json)",s,count=1)
    require(n==1,"Missing stable ID count")
    line=next(l for l in s.splitlines() if l.startswith("The [QSC Assurance catalogue]"))
    s=s.replace(line,line+" [SLH-DSA](Assurance/Components/SLH-DSA/README.md) recorded 29 successful jobs spanning native public-fixture and lifecycle qualification, selected timing and formal verification, and instrumented verification mutations.",1)
    write(rr,s)
    for x in paths.values():require((ROOT/x).is_file(),"Missing catalogue path")
    write(ROOT/"SHA256SUMS",manifest(ROOT))
    subprocess.run(["sha256sum","-c","--quiet","SHA256SUMS"],cwd=OWNER,check=True)
    subprocess.run(["sha256sum","-c","--quiet","SHA256SUMS"],cwd=ROOT,check=True)
    print("PUBLICATION VERIFIED",json.dumps(m),flush=True)

if __name__=="__main__":main()
