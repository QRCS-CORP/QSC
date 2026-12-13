"""Validate final retained CSX evidence and build scoped publication records.
No production binaries or qualification harnesses are executed.
"""
import collections
import hashlib
import json
import re
import struct
import zipfile
from pathlib import Path
ROOT=Path("Assurance/Components/CSX")
R=ROOT/"Results"
BASE="023889ab3573c1be6fb4bb340aa5bbe59f4fa407"
def read(p): return json.loads(p.read_text(encoding="utf-8"))
def save(p,v): p.write_text(json.dumps(v,indent=2)+"\n",encoding="utf-8")
def sha(b): return hashlib.sha256(b).hexdigest()
def elf_check(data,log):
    assert data[:6]==b"\x7fELF\x02\x01"
    mach=struct.unpack_from("<H",data,18)[0]
    assert mach in (62,183)
    off=struct.unpack_from("<Q",data,32)[0]
    size,n=struct.unpack_from("<HH",data,54)
    seg=[]
    for i in range(n):
        typ,flags,f,v,p,fs,ms,al=struct.unpack_from("<IIQQQQQQ",data,off+i*size)
        if typ==1 and flags&1: seg.append((v,v+fs,f))
    rows=total=0
    for line in log.splitlines():
        fields=line.split("\t")
        if len(fields)<2:continue
        m=re.fullmatch(r"\s*([0-9a-f]+):\s*",fields[0])
        if not m:continue
        addr=int(m[1],16);s=fields[1].strip()
        if mach==183 and re.fullmatch(r"[0-9a-f]{8}",s):raw=int(s,16).to_bytes(4,"little")
        elif mach==62 and re.fullmatch(r"(?:[0-9a-f]{2}\s*)+",s):raw=bytes.fromhex(s)
        else:continue
        p=next((f+addr-lo for lo,hi,f in seg if lo<=addr and addr+len(raw)<=hi),None)
        assert p is not None and data[p:p+len(raw)]==raw,(hex(addr),s)
        rows+=1;total+=len(raw)
    assert rows>0
    return {"verified_instruction_byte_rows":rows,"verified_instruction_bytes":total}

archives=read(R/"artifacts.json")["archives"]
assert len(archives)==43 and len({a["artifact_id"] for a in archives})==43
assert sum(a["selection"]=="superseded_infrastructure" for a in archives)==1
res=read(R/"results.json")
profiles=[];cov=[];performance=[]
for a in archives:
    j=read(ROOT/a["raw_result"])
    n=a["name"]
    if any(x.get("mode")=="release" for x in j.get("results",[])):
        groups=j["results"]
        assert len(groups)==2 and all(len(x["tests"])==5 and all(t["status"]=="pass" for t in x["tests"]) for x in groups)
        release=next(x for x in groups if x["mode"]=="release")
        with zipfile.ZipFile(ROOT/a["archive_path"]) as z:
            exe="release.exe" if j["compiler"]=="msvc" else "release"
            raw=z.read(exe)
            assert sha(raw)==release["binary_sha256"]
            log=z.read("disassembly.log")
            p={k:j[k] for k in ("compiler","backend","round_profile","platform","architecture")}
            p.update(artifact_id=a["artifact_id"],release_sha256=sha(raw),disassembly_sha256=sha(log),raw_result=a["raw_result"],source_commit=BASE)
            if exe=="release":
                p["elf_byte_check"]=elf_check(raw,log.decode(errors="replace"))
            else:
                mp=z.read("release.map")
                assert all(s.encode() in mp for s in ("qsc_csx_transform","qsc_intutils_verify","qsc_memutils_secure_erase"))
                p["release_map_sha256"]=sha(mp)
                p["map_scope"]="Original release map; named symbol presence verified, not complete semantic proof."
            profiles.append(p)
            if "static_warning_count" in j:
                c={"artifact_id":a["artifact_id"],"round_profile":j["round_profile"],"backend":j["backend"],"static_warning_count":j["static_warning_count"]}
                if "coverage-report.log" in z.namelist():
                    c["coverage_report"]=z.read("coverage-report.log").decode(errors="replace")
                cov.append(c)
    if "-performance-" in n and a["selection"]=="current":
        assert j["status"]=="measured"
        performance.append({"artifact_id":a["artifact_id"],"backend":j.get("backend"),"results":j["results"]})
assert len(profiles)==22 and sum("elf_byte_check" in p for p in profiles)==20
assert len(performance)==5
save(ROOT/"Analysis"/"release-inventory.json",{"schema_version":"1.0","scope":"Original release digest and disassembly-byte provenance; not transitive noninterference","profiles":profiles})
save(R/"coverage.json",{"schema_version":"1.0","scope":"Recorded source coverage and static diagnostics; not complete path coverage","profiles":cov})
save(R/"performance.json",{"schema_version":"1.0","profiles":performance})
tests={p.stem:read(p) for p in (R/"Tests").glob("*.json")}
for t in tests.values():
    t["test_id"]=t["id"]
    t["subject_id"]="CSX"
    t["acceptance"]="reviewed_scoped"
    for e in t["executions"]:
        e["selection"]=next(a["selection"] for a in archives if a["artifact_id"]==e["artifact_id"])
    save(R/"Tests"/(t["id"]+".json"),t)
def obs(id):
    return [e["observed"] for e in tests[id]["executions"] if e["selection"]=="current"]
for id in ["QSA-CSX-FUNC-001","QSA-CSX-FUNC-002","QSA-CSX-STATE-001","QSA-CSX-STATE-002","QSA-CSX-STATE-003"]:
    assert len(obs(id))==44 and all(v["status"]=="pass" for v in obs(id))
timing=obs("QSA-CSX-CT-2")+obs("QSA-CSX-CT-3")
assert len(timing)==8 and all(v["status"]=="no_timing_difference_detected" for v in timing)
assert all(len(obs(id))==4 and all(x["status"]=="control_qualified" for x in obs(id)) for id in ["QSA-CSX-CT-0","QSA-CSX-CT-1"])
cb=obs("QSA-CSX-CBMC-001")+obs("QSA-CSX-CBMC-003")
assert len(cb)==4 and all(x["status"]=="verified" and x["failed_properties"]==0 for x in cb)
bs=obs("QSA-CSX-BINSEC-002")
assert len(bs)==2 and all(x["status"]=="verified" for x in bs)
assert all(len(obs(id))==2 and all(x["status"]=="control_qualified" for x in obs(id)) for id in ["QSA-CSX-BINSEC-CONTROL-001","QSA-CSX-BINSEC-CONTROL-002"])
metrics={"implementation_profiles":22,"release_and_instrumented_executions":44,"frozen_kat_record_executions":88,"independent_reference_record_executions":1232,"functional_state_group_executions":220,"timing_target_observations":sum(x["samples"] for x in timing),"max_target_abs_t":max(x["max_abs_t"] for x in timing),"cbmc_target_executions":len(cb),"cbmc_successful_target_properties":sum(x["successful_properties"] for x in cb),"binsec_target_executions":len(bs),"fuzz_executions":sum(x["metrics"]["executions"] for x in obs("QSA-CSX-FUZZ-001")),"independent_context_transactions":sum(x["metrics"]["workers_per_test"]*x["metrics"]["transactions_per_worker"]*x["metrics"]["tests"] for x in obs("QSA-CSX-THREAD-001")),"performance_profiles":len(performance),"inverse_trials":512,"diffusion_observations":sum(obs("QSA-CSX-DES-DIFFUSION-"+str(n))[0]["samples"] for n in (20,40)),"integer_model_obligations":3,"release_binaries_reconciled":len(profiles),"elf_instruction_byte_rows_verified":sum(p.get("elf_byte_check",{}).get("verified_instruction_byte_rows",0) for p in profiles),"elf_instruction_bytes_verified":sum(p.get("elf_byte_check",{}).get("verified_instruction_bytes",0) for p in profiles)}
res.update(status="scoped_evidence_consolidated",metrics=metrics,profile_matrix=profiles,final_acceptance="held",superseded_infrastructure_artifact=16650159822)
save(R/"results.json",res)
claims=[]
def ids(pattern):return sorted(i for i in tests if re.search(pattern,i))
def claim(suffix,prop,statement,pattern,cls="executed",status="reviewed_scoped"):
    claims.append({"claim_id":"QSA-CSX-CL-"+suffix,"subject_id":"CSX","property":prop,"statement":statement,"evidence_class":cls,"status":status,"test_ids":ids(pattern),"source_commit":BASE})
claim("FUNC","functional","Recorded implementation agreement across 22 compiler/backend/round profiles.","-FUNC-|-STATE-")
claim("TIMING","timing","No timing difference detected in eight recorded scalar targets; qualified controls.","-CT-")
claim("CBMC","cbmc","Selected bounded erasure and one-byte contracts verified.","-CBMC-")
claim("BINSEC","binsec","Selected scalar authenticated-encryption/disposal relational target verified in both round profiles.","-BINSEC-")
claim("DYNAMIC","dynamic","Recorded public-fixture fuzzing and independent-context concurrency completed.","-FUZZ-|-THREAD-")
claim("COVERAGE","coverage","Recorded scalar source coverage and static analyzer diagnostics retained.","-COVERAGE-|-STATIC-")
claim("PERF","performance","Five GCC backend measurement campaigns completed.","-PERF-")
claim("STRUCTURE","design","Reversible pre-feed-forward core; recorded inverse, empirical diffusion and exact arithmetic checks.","-DES-")
claim("BINARY","binary","Original release provenance reconciled, selected leaf semantic review; complete transitive assessment held.","^$", "inspected","partial")
claims[-1]["records"]=["Analysis/release-inventory.json","Analysis/SEMANTIC-REVIEW.md"]
claim("DESIGN","design","Full profile-specific PRF/cryptanalytic and chained-state security arguments remain open.","-DES-","unverified","held")
claims[-1]["records"]=["Design/RECONCILIATION.md"]
save(R/"claims.json",{"schema_version":"1.0","component":"CSX","publication_status":"scoped_evidence_final_acceptance_held","claims":claims})
app=[]
for discipline,pattern,reason,classification in [
("functional","-FUNC-|-STATE-","Frozen and independently computed public-fixture agreement and lifecycle contracts.","required"),
("memory","-FUNC-|-STATE-","Recorded release and instrumented execution scope.","required"),
("static","-STATIC-","Recorded analyzer profiles only.","required"),
("coverage","-COVERAGE-","Recorded scalar source coverage; no complete path claim.","required"),
("timing","-CT-","Selected scalar targets and controls.","required"),
("cbmc","-CBMC-","Bounded scalar contracts and controls.","required"),
("binsec","-BINSEC-","Selected scalar relational targets and controls.","required"),
("binary","^$","Original release provenance and selected leaf review; transitive semantics held.","required"),
("fuzz","-FUZZ-","Two bounded public-input campaigns.","selective"),
("thread","-THREAD-","Independent contexts only.","selective"),
("performance","-PERF-","Five measured GCC backends.","required"),
("design","-DES-","Structural, empirical and arithmetic evidence; full construction-security obligations held.","required")]:
    app.append({"subject_id":"CSX","discipline":discipline,"classification":classification,"evidence_status":"scoped_recorded_review_held" if discipline in ("binary","design") else "recorded","reason":reason,"test_ids":ids(pattern),"source_commit":BASE})
save(R/"applicability.json",{"schema_version":"1.0","component":"CSX","entries":app})
save(R/"dependency-map.json",{"schema_version":"1.0","source_commit":BASE,"dependencies":[{"component":s,"condition":"Exact source, rate, profile and relevant binary/model compatibility required before claim inheritance. Construction-specific security remains separate."} for s in ("SHA3","CSHAKE","KMAC","Utilities")]})
save(ROOT/"INTEGRATION-HANDOFF.json",{"schema_version":"1.0","component":"CSX","source_commit":BASE,"status":"scoped_evidence_ready_for_catalogue_integration_final_acceptance_held","results":"Results/results.json","claims":"Results/claims.json","applicability":"Results/applicability.json","coverage":"Results/coverage.json","dependencies":"Results/dependency-map.json","analysis":"Analysis/release-inventory.json","design":"Design/RECONCILIATION.md","archives":43,"integrity":"SHA256SUMS"})
readme=(ROOT/"README.md").read_text()
readme=readme.replace("**Status: positive scoped implementation and mathematical results; evidence consolidation and final analytical acceptance pending.**","**Status: implementation qualification and primary-evidence consolidation complete; scoped positive technical assessment; full formal-design and transitive semantic acceptance held.**")
readme=readme.replace("## Technical security assessment (interim)","## Final technical security assessment")
readme=readme.replace("## Recorded execution snapshot","## Recorded qualification results")
readme=re.sub(r"\| CBMC \| .*?\n",f"| CBMC | 4/4 jobs successful; {metrics['cbmc_successful_target_properties']:,} successful target property-check outcomes |\n",readme)
readme=re.sub(r"\| BINSEC \| .*?\n","| BINSEC | 2/2 target executions verified; positive and negative controls qualified |\n",readme)
readme=re.sub(r"\| Fuzz and concurrency \| .*?\n","| Fuzz and concurrency | 200,000 fuzz executions; 1,024 independent-context transactions |\n",readme)
readme=re.sub(r"\| Performance \| .*?\n","| Performance | 5/5 backend measurements completed, including the targeted AVX-512 retry |\n",readme)
readme=re.sub(r"\| Primary artifacts \| .*?\n",f"| Primary artifacts | 43 retained archives; {res['internal_manifest_entries_verified']:,} internal manifest entries verified |\n",readme)
readme=readme.replace("The remaining BINSEC results, targeted AVX-512 measurement, full artifact reconciliation, quantitative cryptanalysis, chained-state proof and interprocedural machine-code assessment remain open. The central Assurance catalogue is not changed until the component acceptance and integration handoff.","All planned qualification jobs completed successfully, counting the targeted replacement of the unavailable-CPU performance job. The original failed infrastructure record is retained. Profile-specific quantitative cryptanalysis and the security reduction for the actual keyed feed-forward function and chained authentication remain open; complete interprocedural machine-code semantic assessment is held. The scoped component evidence is ready for central catalogue integration.")
readme=readme.replace("## Qualification infrastructure",f"""## Extended analytical evidence

The retained-release inventory reconciles all 22 original binary identities, with {metrics['elf_instruction_byte_rows_verified']:,} ELF instruction-byte rows and {metrics['elf_instruction_bytes_verified']:,} bytes matched across 20 Linux release profiles. The two original MSVC release maps contain the named transform, comparison and erasure symbols. These provenance results complement, but do not extend, the initial manual semantic inspection of three ELF profiles.

[Release inventory](Analysis/release-inventory.json) · [Semantic review](Analysis/SEMANTIC-REVIEW.md) · [Design reconciliation](Design/RECONCILIATION.md) · [Primary evidence index](Results/README.md) · [Claim register](Results/claims.json) · [Applicability](Results/applicability.json) · [Coverage](Results/coverage.json) · [Performance](Results/performance.json) · [Integrity manifest](SHA256SUMS)

## Qualification infrastructure""")
(ROOT/"README.md").write_text(readme,encoding="utf-8")
manifest=ROOT/"SHA256SUMS"
manifest.write_text("".join(f"{sha(p.read_bytes())}  {p.relative_to(ROOT).as_posix()}\n" for p in sorted(ROOT.rglob("*")) if p.is_file() and p!=manifest),encoding="utf-8")
print(json.dumps({"metrics":metrics,"test_ids":res["test_ids"],"executions":res["indexed_execution_records"],"archives":len(archives),"manifest_entries":len(manifest.read_text().splitlines())},indent=2))
