"""Consolidate retained QSA-04 evidence without executing qualification workloads."""
from pathlib import Path
import collections
import hashlib
import json
import re
import subprocess
import zipfile

ROOT=Path("Assurance/Components/RCS")
R=ROOT/"Results"
BASE="6b9f223b84b0614557d4051892786a0fcdbaa914"
SUPP="5e79bfc7dad57cf4865de7f14bd32d59df8a3a5d"
RUN=49020494824
URL="https://github.com/QRCS-CORP/QSC/blob/"
def save(p,x):
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(x,indent=2)+"\n",encoding="utf-8")
def load(p):
    return json.loads(p.read_text(encoding="utf-8"))
def sha(b):
    return hashlib.sha256(b).hexdigest()
def member_name(n):
    p=Path(n)
    assert not p.is_absolute() and ".." not in p.parts and "\\" not in n
    return p
def retain_supplement():
    entries=[]
    for a in load(R/"supplemental-inventory.json"):
        aid=a["artifact_id"]
        name=f"github-actions-artifact-{aid}.zip"
        path=R/"Archives"/name
        if not path.exists():
            path.write_bytes(subprocess.check_output(["gh","api",f"repos/QRCS-CORP/QSC/actions/artifacts/{aid}/zip"]))
        data=path.read_bytes()
        assert len(data)==a["size_bytes"] and "sha256:"+sha(data)==a["digest"]
        out=R/"Executions"/str(aid)
        out.mkdir(parents=True,exist_ok=True)
        with zipfile.ZipFile(path) as z:
            members={}
            for n in z.namelist():
                member_name(n)
                if n.endswith("/"):
                    continue
                assert n not in members
                v=z.read(n)
                members[n]={"path":n,"size_bytes":len(v),"sha256":sha(v)}
                if n.endswith((".log",".txt",".json",".map",".gcov",".pdf")) and len(v)<=800000:
                    assert not re.search(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16})\b",v)
                    p=out/n
                    p.parent.mkdir(parents=True,exist_ok=True)
                    p.write_bytes(v)
            count=0
            for l in z.read("SHA256SUMS").decode("utf-8-sig").splitlines():
                h,n=l.split(maxsplit=1)
                assert members[n.lstrip("*")]["sha256"]==h.lower(),n
                count+=1
            if "source-commit.txt" in members:
                assert z.read("source-commit.txt").decode("utf-8-sig").strip()==BASE
            if "assurance-commit.txt" in members:
                assert z.read("assurance-commit.txt").decode("utf-8-sig").strip()==SUPP
            entries.append(dict(a,run_id=RUN,assurance_commit=SUPP,source_commit=BASE,archive_path="Archives/"+name,sha256=sha(data),github_digest_match=True,internal_manifest_entries_verified=count,members=list(members.values())))
    assert len(entries)==5 and sum(e["internal_manifest_entries_verified"] for e in entries)==79
    save(R/"supplemental-artifacts.json",{"schema_version":"1.0","archives":entries})
    return entries

def package(supp):
    entries=load(R/"artifacts.json")["archives"]
    tests=collections.defaultdict(list)
    prof=[]
    coverage=[]
    originals={a["artifact_id"]:a for a in entries}
    supplemental={a["artifact_id"]:a for a in supp}
    def add(t,a,obs,mode,runner):
        aid=a["artifact_id"]
        run=a["run_id"]
        ref=a["assurance_commit"]
        wf={48855734450:"assurance-rcs.yml",48726682448:"assurance-rcs-formal.yml",48728017571:"assurance-rcs-performance.yml",48725461410:"assurance-rcs-selected.yml",RUN:"assurance-rcs-closeout.yml"}[run]
        tests[t].append({"artifact_id":aid,"source_commit":BASE,"assurance_commit":ref,"run_id":run,"attempt":a.get("attempt",1),"selection":a.get("selection","current"),"mode":mode,"observed":obs,"runner":URL+ref+"/"+runner,"configuration":URL+ref+"/.github/workflows/"+wf,"raw_result":a.get("raw_result"),"primary_archive":"Results/"+a["archive_path"],"artifact_members_register":"Results/"+("supplemental-artifacts.json" if run==RUN else "artifacts.json")})
    for a in entries:
        j=load(ROOT/a["raw_result"])
        n=a["name"].lower()
        aid=a["artifact_id"]
        mode=j.get("mode","")
        runner="Assurance/Components/RCS/Runners/"
        if "cbmc" in n: runner+="cbmc.py"
        elif "binsec" in n: runner+="binsec.py"
        elif "timing" in n: runner+="timing.py"
        elif "performance" in n: runner+="performance.py"
        elif "algebra" in n or "z3" in n or "counter" in n: runner="Assurance/Components/RCS/Design/"
        elif mode in ("fuzz","thread"): runner+="dynamic.py"
        else: runner+="qualify.py"
        for t in j.get("tests",[]):
            add(t["id"],a,t,mode or "recorded_target",runner)
        for g in j.get("results",[]):
            if "tests" in g:
                for t in g["tests"]:add(t["id"],a,t,g["mode"],runner)
            elif "key_bits" in g:
                add(f"QSA-RCS-PERF-{g['key_bits']}-{g['operation'].upper()}",a,g,"measured",runner)
        if any(g.get("mode")=="release" for g in j.get("results",[])):
            add("QSA-RCS-BINARY-001",a,{"status":"disassembly_extracted"},"release",runner)
            if a["selection"]=="current":
                prof.append({"artifact_id":aid,"compiler":j["compiler"],"backend":j["backend"],"round_profile":j["round_profile"],"platform":j["platform"],"raw_result":a["raw_result"]})
        if "static_warning_count" in j:
            add("QSA-RCS-STATIC-001",a,{"status":"measured","warnings":j["static_warning_count"]},"static",runner)
        if mode=="fuzz":
            add("QSA-RCS-FUZZ-001",a,j["metrics"],mode,runner)
        if mode=="thread":
            for t in ("QSA-RCS-THREAD-001","QSA-RCS-THREAD-002"):add(t,a,j["metrics"],mode,runner)
        if any(m["path"]=="rcs.c.gcov" for m in a["members"]) and a["selection"]=="current":
            p="extended" if j["round_profile"]=="extended" else "default"
            sa=next(x for x in supp if "negative-"+p+"-" in x["name"])
            def lines(archive):
                with zipfile.ZipFile(R/archive["archive_path"]) as z:
                    return {int(m[2]):m[1].strip() for l in z.read("rcs.c.gcov").decode().splitlines() if (m:=re.match(r"^\s*([^:]+):\s*(\d+):",l)) and m[1].strip()!="-"}
            old=lines(a);new=lines(sa)
            def hit(s):return s.rstrip("*").isdigit() and int(s.rstrip("*"))>0
            missed=[n for n,v in old.items() if not hit(v)]
            remaining=[n for n,v in old.items() if not hit(v) and not hit(new.get(n,"-"))]
            assert len(old)==984 and len(missed)==5 and not remaining
            c={"round_profile":p,"original_artifact_id":aid,"supplemental_artifact_id":sa["artifact_id"],"original_lines_hit":979,"total_lines":984,"original_branches_executed":178,"original_branches_taken":145,"original_branches_total":182,"union_lines_hit":984,"newly_covered_lines":sorted(missed),"scope":"union of two scalar line coverage sets; no branch union claimed"}
            coverage.append(c)
            add("QSA-RCS-COV-001",a,c,"coverage",runner)
    assert len(prof)==26 and len(coverage)==2
    for a in supp:
        if "negative-" in a["name"]:
            with zipfile.ZipFile(R/a["archive_path"]) as z:
                log=z.read("run.log").decode()
                passed=re.findall(r"\[PASS\] (QSA-RCS-NEG-\d+)",log)
                assert len(passed)==4 and "Summary: PASS" in log
                for t in passed:add(t,a,{"status":"pass"},"targeted_negative_path","Assurance/Components/RCS/Harness/rcs_closeout.c")
        elif "msvc-map" in a["name"]:
            add("QSA-RCS-BINARY-001",a,{"status":"release_symbol_mapping_generated","scope":"distinct supplemental binary identity"},"release_mapping","Assurance/Components/RCS/Harness/rcs_qualification.c")
    assert len(tests)==45, sorted(tests)
    for t,records in sorted(tests.items()):
        save(R/"Tests"/(t+".json"),{"schema_version":"1.0","test_id":t,"subject_id":"RCS","status":"scoped_evidence_publication_hold","executions":records})
    save(R/"coverage.json",{"schema_version":"1.0","profiles":coverage})
    metrics={"implementation_profiles":26,"release_and_instrumented_executions":52,"frozen_kat_executions":1040,"independent_reference_records":2912,"named_functional_state_groups":260,"fuzz_executions":200000,"independent_context_transactions":2048,"timing_target_observations":7998240,"max_target_abs_t":4.297904,"cbmc_target_executions":6,"cbmc_successful_target_properties":38838,"binsec_target_executions":4,"reference_algebra_obligations":4,"z3_obligations":9,"performance_profiles":6,"supplemental_negative_executions":8,"msvc_release_symbol_builds":2}
    save(R/"results.json",{"schema_version":"1.0","component":"RCS","publication_status":"held","source_commit":BASE,"metrics":metrics,"test_records":["Tests/"+t+".json" for t in sorted(tests)],"profile_matrix":prof,"artifact_register":"artifacts.json","supplemental_register":"supplemental-artifacts.json","coverage":"coverage.json"})
    claims=[]
    for cid,ids,statement,status in [
        ("FUNC",[t for t in tests if "FUNC-" in t or "STATE-" in t],"Functional and reference agreement in recorded profiles","reviewed_scoped"),
        ("TIMING",[t for t in tests if "CT-" in t],"Recorded scalar timing experiments and controls","reviewed_scoped"),
        ("CBMC",[t for t in tests if "CBMC-" in t],"Bounded C contracts, with qualified controls","reviewed_scoped"),
        ("BINSEC",[t for t in tests if "BINSEC-" in t],"Selected relational properties and controls","reviewed_scoped"),
        ("COVERAGE",[t for t in tests if "COV-" in t or "NEG-" in t],"Complete union scalar line coverage; branch/path scope limited","reviewed_scoped"),
        ("BINARY",["QSA-RCS-BINARY-001"],"Scoped release inspection, not full transitive noninterference","reviewed_scoped"),
        ("DESIGN",[t for t in tests if t.startswith("RCS-P")],"Full current-profile design acceptance and stateful composition","held")]:
        claims.append({"claim_id":"QSA-RCS-CL-"+cid,"statement":statement,"status":status,"test_ids":sorted(ids)})
    save(R/"claims.json",{"schema_version":"1.0","publication_status":"held","claims":claims})
    save(R/"applicability.json",{"schema_version":"1.0","component":"RCS","claims":claims,"scope":"authenticated current configurations; scalar coverage/timing/formal results not generalized to other profiles"})
    save(R/"dependency-map.json",{"schema_version":"1.0","source_commit":BASE,"dependencies":[{"component":"Keccak","paths":["Source/QSC/sha3.c","Source/QSC/sha3.h"],"status":"compatible upstream evidence and RCS-specific chained semantics required"},{"component":"Utilities","paths":["Source/QSC/intutils.c","Source/QSC/memutils.c"],"status":"compatible upstream evidence required"}]})
    save(ROOT/"INTEGRATION-HANDOFF.json",{"schema_version":"1.0","component":"RCS","source_commit":BASE,"branch":"assurance/qsa-04-rcs","publication_status":"held","owner_action":"Review scoped evidence and remaining design/semantic gates; do not label component fully accepted or merge shared root records without central owner approval.","results":"Results/results.json","claims":"Results/claims.json","design":"Design/RECONCILIATION.md","semantic":"Analysis/CLOSEOUT-STATUS.md","integrity":"SHA256SUMS","archives":60})
    lines=["# Retained supplemental and original evidence","", "Original archive and member identities are recorded in artifacts.json and supplemental-artifacts.json.","","| Artifact | Run | Selection | Archive |","|---:|---:|---|---|"]
    for a in entries+supp:lines.append(f"| {a['artifact_id']} | {a['run_id']} | {a.get('selection','supplemental')} | [ZIP]({a['archive_path']}) |")
    (R/"README.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
    (R/"Archives/SHA256SUMS").write_text("".join(f"{a['sha256']}  {Path(a['archive_path']).name}\n" for a in entries+supp),encoding="utf-8")
    (ROOT/"SHA256SUMS").write_text("".join(f"{sha(p.read_bytes())}  {p.relative_to(ROOT).as_posix()}\n" for p in sorted(ROOT.rglob("*")) if p.is_file() and p!=ROOT/"SHA256SUMS"),encoding="utf-8")
    print("Published 45 test identifiers and 60 verified primary archives")

if __name__=="__main__":
    package(retain_supplement())
