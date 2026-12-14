"""QSA-02 publication from immutable retained qualification archives; no test reruns."""
import collections
import gzip
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

BASE = "8d2ed568276a8009cf4bea8181640ee149c71a46"
QUAL = "2c9b2675cf4bda95942c7d296d8a065b7629ae8c"
RUN = 49221157140
REPO = "https://github.com/QRCS-CORP/QSC"
ROOT = Path.cwd()
A = ROOT / "Assurance"
C = A / "Components/SHA2"
R = C / "Results"
S = C / "Analysis"
META = Path(sys.argv[1]).resolve()
INPUT = Path(sys.argv[2]).resolve()
ARCHIVE = R / "Archives"
EXEC = R / "Executions"
TEST = R / "Tests"
for p in (ARCHIVE, EXEC, TEST, S):
    p.mkdir(parents=True, exist_ok=True)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")

def md(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value.rstrip() + "\n", encoding="utf-8", newline="\n")

def read(path):
    return json.loads(path.read_text(encoding="utf-8"))

def git_blob(ref, path):
    return subprocess.check_output(["git", "show", f"{ref}:{path}"])

def rel(path):
    return path.relative_to(A).as_posix()

def comp(path):
    return path.relative_to(C).as_posix()

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def sections(b):
    if b[:4] == b"\x7fELF":
        require(b[:6] == b"\x7fELF\x02\x01", "Unexpected ELF format")
        off = struct.unpack_from("<Q", b, 40)[0]
        size, n = struct.unpack_from("<HH", b, 58)
        return [(addr, fo, sz) for i in range(n)
                for _, t, flags, addr, fo, sz, _, _, _, _ in
                [struct.unpack_from("<IIQQQQIIQQ", b, off+i*size)]
                if t == 1 and flags & 4]
    off = struct.unpack_from("<I", b, 60)[0]
    require(b[off:off+4] == b"PE\0\0", "Unexpected PE format")
    n = struct.unpack_from("<H", b, off+6)[0]
    sz = struct.unpack_from("<H", b, off+20)[0]
    opt = off+24
    require(struct.unpack_from("<H", b, opt)[0] == 0x20b, "Expected PE32+")
    imagebase = struct.unpack_from("<Q", b, opt+24)[0]
    result = []
    for i in range(n):
        x = opt+sz+40*i
        _, va, rawsz, fo = struct.unpack_from("<IIII", b, x+8)
        flags = struct.unpack_from("<I", b, x+36)[0]
        if flags & 0x20000000:
            result.append((imagebase+va, fo, rawsz))
    return result

def bytes_at(b, sec, addr, n):
    for va, fo, sz in sec:
        if va <= addr and addr+n <= va+sz:
            return b[fo+addr-va:fo+addr-va+n]
    return None

def inspect_binary(z, j, aid):
    win = j["compiler"] == "msvc"
    arm = j["backend"].startswith("arm")
    suffix = ".exe" if win else ""
    b = z.read("release"+suffix)
    san = z.read("sanitizer"+suffix)
    sec = sections(b)
    d = z.read("disassembly.log").decode(errors="replace")
    rows = nbytes = 0
    current = None
    symbols = collections.Counter()
    leaves = collections.defaultdict(list)
    for line in d.splitlines():
        sym = (re.match(r"^([A-Za-z_?][^:]*):\s*$", line) if win
               else re.match(r"^([0-9a-f]+) <([^>]+)>:$", line))
        if sym:
            current = sym[1] if win else sym[2]
        pattern = (r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2} )+)" if win
                   else r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+" if arm
                   else r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )*[0-9a-f]{2})\s+")
        m = re.match(pattern, line)
        if not m:
            continue
        address = int(m[1], 16)
        value = bytes.fromhex(m[2])
        if arm:
            value = value[::-1]
        require(bytes_at(b, sec, address, len(value)) == value,
                f"Instruction bytes mismatch {aid}: {address:x}")
        rows += 1
        nbytes += len(value)
        if current:
            symbols[current] += 1
            if current in ("qsc_memutils_are_equal", "qsc_memutils_secure_erase"):
                leaves[current].append(line.strip())
    require(rows > 0 and len(leaves) == 2, f"Missing release regions {aid}")
    for mode, data in (("release", b), ("sanitizer", san)):
        record = next(x for x in j["results"] if x["mode"] == mode)
        require(sha(data) == record["binary_sha256"], f"Binary hash {aid}/{mode}")
    return {"artifact_id": aid, "compiler": j["compiler"], "backend": j["backend"],
            "release_sha256": sha(b), "sanitizer_sha256": sha(san),
            "disassembly_sha256": sha(z.read("disassembly.log")),
            "matched_instruction_rows": rows, "matched_instruction_bytes": nbytes,
            "symbols": {k:v for k,v in symbols.items() if k.startswith(
                ("qsc_sha","qsc_hmac","qsc_hkdf","qsc_pbmac1","qsc_memutils"))},
            "leaf_instructions": dict(leaves)}

records = []
tests = collections.defaultdict(list)
binary = []
coverage = []
timing = []
formal = []
performance = []
fuzz = []
source_identity = []
manifest_entries = 0
func_count = 0
coverage_group_count = 0
SOURCE = {}
expected_profiles = {(c,b) for c in ("gcc","clang") for b in
    ("scalar","shani","avx2","avx2-shani","avx512","arm-scalar","arm256","arm512")}
expected_profiles.add(("msvc","scalar"))
seen_profiles = set()
metadata = read(META)
require(metadata["total_count"] == 39 and len(metadata["artifacts"]) == 39,
        "Expected exact original 39-archive inventory")

def observe(tid, subject, discipline, aid, observation, member=None, mode=None):
    rec = {"artifact_id":aid, "run_id":RUN,"source_commit":BASE,
           "assurance_commit":QUAL,"selection":"current","subject_id":subject,
           "discipline":discipline,"mode":mode,"observation":observation,
           "primary_archive":f"Results/Archives/github-actions-artifact-{aid}.zip",
           "raw_result":f"Results/Executions/{aid}/results.json" if
               (EXEC/str(aid)/"results.json").is_file() else None,
           "primary_member":member,
           "workflow":f"{REPO}/blob/{QUAL}/.github/workflows/assurance-sha2.yml"}
    tests[tid].append(rec)

def subject_for(tid):
    if "PBMAC1" in tid:
        return "PBMAC1"
    if "HKDF" in tid:
        return "HKDF"
    if "HMAC" in tid:
        return "HMAC"
    return "SHA2"

for item in sorted(metadata["artifacts"],key=lambda x:x["name"]):
    aid = item["id"]
    require(not item["expired"] and item["workflow_run"]["head_sha"] == QUAL,
            f"Wrong source/expired archive {aid}")
    p = INPUT / f"github-actions-artifact-{aid}.zip"
    digest = sha(p.read_bytes())
    require(item["digest"] == "sha256:"+digest and p.stat().st_size == item["size_in_bytes"],
            f"GitHub archive digest/size mismatch {aid}")
    ap = ARCHIVE/p.name
    shutil.copyfile(p,ap)
    d = EXEC/str(aid)
    d.mkdir(exist_ok=True)
    with zipfile.ZipFile(p) as z:
        ns = z.namelist()
        require(len(set(ns))==len(ns) and z.testzip() is None, f"ZIP structure {aid}")
        members = []
        for info in z.infolist():
            if not info.is_dir():
                members.append({"path":info.filename,"size_bytes":info.file_size,
                                "sha256":sha(z.read(info))})
        checks = []
        for m in [n for n in ns if n.endswith("SHA256SUMS")]:
            count = 0
            for line in z.read(m).decode().splitlines():
                h, path = line.split("  ",1)
                path = (Path(m).parent/path).as_posix()
                require(sha(z.read(path))==h, f"Internal manifest {aid}/{path}")
                count += 1
            checks.append({"manifest":m,"entries_verified":count})
            manifest_entries += count
        raw = next((n for n in ns if n.endswith("results.json")),None)
        j = json.loads(z.read(raw)) if raw else {}
        if raw:
            require(j["source_commit"]==BASE and j["assurance_commit"]==QUAL,
                    f"Wrong qualification provenance {aid}")
            (d/"results.json").write_bytes(z.read(raw))
            require(j["status"] in ("executed_review_pending","screening_completed",
                    "selected_verified","measured"), f"Unexpected execution disposition {aid}")
        for n in ns:
            if n.endswith(("release-run.log","sanitizer-run.log","coverage-run.log",
                           "-coverage-report.log","-static-analysis.log",".result.json",
                           "reference.json","compiled-macros.log","compiler-version.log",
                           "changed-files.log","syntax.log")):
                (d/Path(n).name).write_bytes(z.read(n))
        records.append({"artifact_id":aid,"name":item["name"],"size_bytes":p.stat().st_size,
                        "digest":item["digest"],"github_digest_match":True,"run_id":RUN,
                        "assurance_commit":QUAL,"selection":"current",
                        "archive_path":comp(ap),"raw_result":comp(d/"results.json") if raw else None,
                        "raw_result_member":raw,"original_status":j.get("status","preflight"),
                        "internal_manifest_entries_verified":sum(x["entries_verified"] for x in checks),
                        "manifest_checks":checks,"members":members})
        if not raw:
            require("preflight" in item["name"] and "syntax.log" in ns,"Missing preflight")
            observe("QSA-SHA2-PREFLIGHT-001","SHA2","preflight",aid,
                    {"status":"completed","scope":"Source diff, generated references and syntax"},
                    "changed-files.log")
        if j.get("compiler") and j.get("status")=="executed_review_pending":
            profile=(j["compiler"],j["backend"])
            require(profile in expected_profiles and profile not in seen_profiles,f"Profile {profile}")
            seen_profiles.add(profile)
            require(len(j["results"])==2 and {x["mode"] for x in j["results"]}=={"release","sanitizer"},
                    f"Build modes {aid}")
            for result in j["results"]:
                require(len(result["tests"])==13 and all(t["status"]=="pass" for t in result["tests"]),
                        f"Functional group failure {aid}")
                log=result["mode"]+"-run.log"
                require("Summary: PASS" in z.read(log).decode(),f"Missing summary {aid}")
                for t in result["tests"]:
                    observe(t["id"],subject_for(t["id"]),"functional",aid,
                            dict(t,compiler=j["compiler"],backend=j["backend"],
                                 binary_sha256=result["binary_sha256"]),log,result["mode"])
                    func_count += 1
            for f,h in j["source_sha256"].items():
                if f not in SOURCE:
                    b=git_blob(BASE,"Source/QSC/"+f)
                    lf=b.replace(b"\r\n",b"\n")
                    SOURCE[f]={"git_blob_sha256":sha(b),"lf_sha256":sha(lf),
                               "crlf_sha256":sha(lf.replace(b"\n",b"\r\n"))}
                require(h in SOURCE[f].values(),f"Source identity discrepancy {aid}/{f}")
            source_identity.append({"artifact_id":aid,"compiler":j["compiler"],
                                    "backend":j["backend"],"source_sha256":j["source_sha256"],
                                    "normalization":"Git blob, LF or CRLF byte representation verified"})
            br=inspect_binary(z,j,aid)
            binary.append(br)
            observe("QSA-SHA2-BINARY-001","SHA2","binary",aid,
                    {k:v for k,v in br.items() if k not in ("leaf_instructions","symbols")},
                    "disassembly.log","retained_release_inspection")
            if j["compiler"]=="gcc":
                log=z.read("coverage-run.log").decode()
                matches=re.findall(r"^\[PASS\] (QSA-\S+)",log,re.M)
                require(len(matches)==13 and "Summary: PASS" in log,f"Coverage execution {aid}")
                for tid in matches:
                    observe(tid,subject_for(tid),"functional",aid,
                            {"status":"pass","compiler":"gcc","backend":j["backend"]},
                            "coverage-run.log","coverage")
                    coverage_group_count += 1
                for mod in ("sha2","pbmac1"):
                    name=f"coverage-{mod}.gcov.json.gz"
                    f=next(f for f in json.loads(gzip.decompress(z.read(name)))["files"]
                           if f["file"].endswith("/"+mod+".c"))
                    ls=f["lines"]
                    branches=[b for l in ls for b in l.get("branches",[])]
                    row={"artifact_id":aid,"backend":j["backend"],"module":mod,
                         "functions":[sum(x["execution_count"]>0 for x in f["functions"]),len(f["functions"])],
                         "lines":[sum(x["count"]>0 for x in ls),len(ls)],
                         "branch_outcomes":[sum(b["count"]>0 for b in branches),len(branches)],
                         "uncovered_lines":[l["line_number"] for l in ls if not l["count"]],
                         "static_warning_count":j["static_warning_counts"][mod]}
                    require(row["static_warning_count"]==0 and not z.read(mod+"-static-analysis.log").strip(),
                            f"Review static diagnostics {aid}/{mod}")
                    coverage.append(row)
                    observe("QSA-SHA2-COV-001","SHA2","coverage",aid,row,name)
                    observe("QSA-SHA2-STATIC-001","SHA2","static",aid,
                            {"module":mod,"compiler":"gcc","backend":j["backend"],"warnings":0},
                            mod+"-static-analysis.log")
        elif j.get("shard"):
            for t in j["tests"]:
                data=z.read(t["trace"])
                batch=49999
                require(len(data)%(batch*9)==0,"Trace extent")
                counts=[0,0]
                for start in range(0,len(data),batch*9):
                    classes=data[start:start+batch]
                    require(classes.count(0)+classes.count(1)==batch,"Trace classes")
                    counts[0]+=classes.count(0)
                    counts[1]+=classes.count(1)
                control=t["name"].endswith("control")
                require(t["status"]==("control_qualified" if control else "no_timing_difference_detected"),
                        f"Timing result {aid}")
                if not control:
                    require(t["samples"]>=1000000 and t["max_abs_t"]<10 and not t["detected"],
                            f"Timing threshold {aid}")
                row=dict(t,artifact_id=aid,compiler=j["compiler"],shard=j["shard"],
                         raw_class_counts=counts,raw_records=sum(counts),trace_bytes=len(data))
                timing.append(row)
                subject=("HMAC" if t["name"].startswith("hmac") else
                         "HKDF" if t["name"].startswith("hkdf") else
                         "PBMAC1" if t["name"].startswith("pbmac1") else "SHA2")
                observe(t["id"],subject,"timing",aid,row,t["trace"])
        elif j.get("engine"):
            require(j["controls_qualified"] and j["status"]=="selected_verified","Formal controls")
            for t in j["tests"]:
                target=t["status"]=="verified"
                require(target or t["status"]=="control_qualified",f"Formal disposition {aid}")
                member=str(Path(raw).parent/t["log"])
                require(member in ns,"Missing formal primary log")
                if j["engine"]=="cbmc":
                    events=json.loads(z.read(member))
                    outcomes=[p for e in events if isinstance(e,dict) for p in e.get("result",[])]
                    require(len(outcomes)==t["property_count"],"CBMC property register")
                    require(sum(p["status"]=="SUCCESS" for p in outcomes)==t["successful_properties"],
                            "CBMC property counts")
                    if target:
                        require(all(p["status"]=="SUCCESS" for p in outcomes),"CBMC target not all successful")
                elif target:
                    log=z.read(member).decode(errors="replace")
                    require(t["tool_status"]=="secure" and "Exploration is incomplete" not in log,
                            "BINSEC completion")
                row=dict(t,artifact_id=aid,engine=j["engine"],controls_qualified=True)
                formal.append(row)
                observe(t["id"],subject_for(t["id"]),j["engine"],aid,row,member)
        elif j.get("mode")=="fuzz":
            require(j["metrics"]["executions"]>=100000,"Fuzz count")
            row=dict(j["metrics"],artifact_id=aid)
            fuzz.append(row)
            observe("QSA-SHA2-FUZZ-001","PBMAC1","fuzz",aid,row,"fuzz.log")
        elif j.get("status")=="measured":
            require(len(j["results"])==12,"Performance count")
            for t in j["results"]:
                require(len(t["samples"])==5 and all(s["seconds"]>0 for s in t["samples"]),"Performance samples")
                row=dict(t,artifact_id=aid,backend=j["backend"])
                performance.append(row)
                family={"digest":"SHA2","hmac":"HMAC","hkdf":"HKDF","pbmac1":"PBMAC1"}[t["operation"]]
                tid=f"QSA-SHA2-PERF-{t['operation'].upper()}-{t['digest_bits']}"
                observe(tid,family,"performance",aid,row,"core-measurements.log")

require(seen_profiles==expected_profiles,"Incomplete implementation matrix")
require(func_count==442 and coverage_group_count==104 and manifest_entries==922,"Reconciliation totals")
targets=[x for x in timing if x["status"]=="no_timing_difference_detected"]
cb=[x for x in formal if x["engine"]=="cbmc" and x["status"]=="verified"]
bs=[x for x in formal if x["engine"]=="binsec" and x["status"]=="verified"]
require(len(targets)==16 and len(cb)==5 and len(bs)==3 and len(performance)==96
        and len(fuzz)==1 and len(binary)==17 and len(coverage)==16,"Incomplete disciplines")
metrics={"jobs":39,"primary_archives":39,"github_digest_matches":39,
         "internal_manifest_entries_verified":manifest_entries,"implementation_profiles":17,
         "release_and_sanitizer_builds":34,"release_sanitizer_named_groups":func_count,
         "coverage_named_groups":coverage_group_count,"gcc_static_profiles":8,"static_warnings":0,
         "timing_target_executions":len(targets),"timing_target_observations":sum(x["samples"] for x in targets),
         "maximum_target_absolute_t":max(x["max_abs_t"] for x in targets),
         "cbmc_target_executions":len(cb),"cbmc_successful_target_properties":sum(x["successful_properties"] for x in cb),
         "binsec_target_executions":len(bs),"fuzz_executions":fuzz[0]["executions"],
         "performance_profiles":8,"performance_measurement_sets":len(performance),
         "release_binary_identities":len(binary),
         "instruction_byte_rows":sum(x["matched_instruction_rows"] for x in binary),
         "instruction_bytes":sum(x["matched_instruction_bytes"] for x in binary),
         "comparison_erasure_leaf_rows":sum(len(v) for x in binary for v in x["leaf_instructions"].values())}
require(metrics["instruction_byte_rows"]==268961 and metrics["instruction_bytes"]==1092326,
        "Independent retained-release byte reconciliation mismatch")
put(R/"artifacts.json",{"schema_version":"1.0","component":"SHA2","archives":records})
put(R/"coverage.json",{"schema_version":"1.0","component":"SHA2","profiles":coverage})
put(R/"timing.json",{"schema_version":"1.0","component":"SHA2","executions":timing})
put(R/"formal.json",{"schema_version":"1.0","component":"SHA2","executions":formal})
put(R/"performance.json",{"schema_version":"1.0","component":"SHA2","executions":performance})
put(S/"release-inventory.json",{"schema_version":"1.0","profiles":binary})
put(S/"source-identity.json",{"schema_version":"1.0","source_commit":BASE,"files":SOURCE,
                              "profile_records":source_identity})
put(R/"retention-inventory.json",{"schema_version":"1.0","campaign":"QSA-02","source_commit":BASE,
    "assurance_commit":QUAL,"run_id":RUN,"current_archives":[r["artifact_id"] for r in records],
    "history":[{"job_id":151423177347,"attempt":1,"job":"gcc-avx2-shani-core",
                "status":"infrastructure_failure","reason":"External Microsoft APT repository returned HTTP 403 before compilation",
                "selection":"superseded","log_url":f"{REPO}/actions/runs/{RUN}/job/151423177347"},
               {"artifact_id":16796731233,"attempt":2,"status":"success","selection":"current"}]})

# Historical Demo results are deliberately not counted as current qualification runs.
acvp_root="https://github.com/QRCS-CORP/QSC-ACVP/blob/eeb9c2988bc0440eaee030c0c63d4678993c3e57/Source/ACVP/docs/evidence/2026-11/"
historical=[
 ("SHA2-256","787624",43321340135,["4148700"],"01_SHA2-256_session_787624.json"),
 ("SHA2-384","787625",43328100214,["4148701"],"02_SHA2-384_session_787625.json"),
 ("SHA2-512","787626",43328944584,["4148702"],"03_SHA2-512_session_787626.json"),
 ("HMAC-SHA2-256","787644",43341213710,["4148782","4148783"],"08_HMAC-SHA2-256_session_787644.json"),
 ("HMAC-SHA2-384","787646",43341894638,["4148786","4148787"],"09_HMAC-SHA2-384_session_787646.json"),
 ("HMAC-SHA2-512","787648",43342406504,["4148790","4148791"],"10_HMAC-SHA2-512_session_787648.json"),
 ("PBKDF","787672",43361501531,["4148920","4148921","4148922","4148923"],"15_PBKDF_session_787672.json"),
 ("KDA-HKDF","787994",43518311133,["4151871","4151872","4151873","4151874","4151875","4151876","4151877","4151878","4151879"],"20_KDA-HKDF_session_787994.json")]
old_pins=("43c8aa2afe9d38c3ddf9bac0107196545981ac28","5d85f25866f9fa08654791265f08f43f95674a53")
related_files=("sha2.c","sha2.h","pbmac1.c","pbmac1.h","memutils.c","memutils.h",
               "intutils.c","intutils.h","qsccommon.h","intrinsics.h")
historical_comparison=[]
for pin in old_pins:
    try:
        match={f:git_blob(pin,"Source/QSC/"+f)==git_blob(BASE,"Source/QSC/"+f) for f in related_files}
    except subprocess.CalledProcessError:
        match={f:None for f in related_files}
    historical_comparison.append({"source_commit":pin,"matched_files":match})
put(S/"acvts-reconciliation.json",{"schema_version":"1.0","manifest":acvp_root+"evidence-manifest.json",
    "current_source":BASE,"source_comparison":historical_comparison,
    "historical_records":[{"target":t,"session":s,"run_id":r,"vector_sets":v,
      "source_commit":old_pins[1] if t=="KDA-HKDF" else old_pins[0],
      "server_passed":True,"status":"PASS_DEMO_SAMPLE","record":acvp_root+"sanitized_server_results/"+f}
      for t,s,r,v,f in historical],
    "disposition":"Historical manifest reports successful Demo samples. Not new sessions, certification, PBMAC1 verification, or unconditional inheritance. Complete historical adapter and toolchain reconciliation not established."})

for tid,ex in sorted(tests.items()):
    put(TEST/(tid+".json"),{"schema_version":"1.0","id":tid,"test_id":tid,
        "component":"SHA2","subject_id":ex[0]["subject_id"],"acceptance":"reviewed_scoped",
        "evidence_class":"inspected" if ex[0]["discipline"] in ("binary","coverage","static") else "executed",
        "executions":ex})
metrics["stable_test_ids"]=len(tests)
metrics["indexed_execution_records"]=sum(len(x) for x in tests.values())
put(R/"results.json",{"schema_version":"1.0","component":"SHA2","campaign":"QSA-02",
    "status":"scoped_evidence_consolidated","source_commit":BASE,"assurance_commit":QUAL,
    "run_id":RUN,"final_acceptance":"held","metrics":metrics,
    "test_records":[comp(TEST/(tid+".json")) for tid in sorted(tests)],
    "profile_matrix":[{k:v for k,v in b.items() if k not in ("leaf_instructions","symbols")} for b in binary]})

subjects={
 "SHA2":("SHA-2 secure hash family","SHA-256, SHA-384, SHA-512",
         "FIPS 180-4 specifies the digest algorithms. The compression functions use fixed-width modular additions, rotations, logical functions and fixed round schedules. Digest sizes are 256, 384 and 512 bits. Collision resistance and preimage resistance are distinct security properties; neither is proved by implementation tests.",
         "All three digest variants agree with independent Python references over 28 message lengths, including empty input, padding and block boundaries, and the published abc compression fixtures. Streaming and one-shot equivalence and disposal were exercised in all 17 profiles. Selected GCC scalar SHA-256 and SHA-512 compression paths completed relational binary verification."),
 "HMAC":("HMAC keyed message authentication","HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512",
         "RFC 2104 defines the inner and outer keyed hash construction, and RFC 4231 supplies SHA-2 known-answer vectors. Keys longer than the digest block size are hashed before pad construction. Authentication strength depends on the selected hash, secret key entropy and tag policy.",
         "All variants agree with independent reference MACs across eight key lengths and 28 message lengths and the RFC 4231 case 1 vectors. Incremental processing, explicit disposal and finalization erasure were exercised. Six scalar keyed timing target executions detected no timing difference at the stated threshold. Three bounded HMAC disposal targets and a selected scalar HMAC-SHA-256 relational target completed verification."),
 "HKDF":("HKDF extract-and-expand key derivation","HKDF-SHA-256, HKDF-SHA-384, HKDF-SHA-512",
         "RFC 5869 specifies extraction by HMAC and counter-based expansion. The maximum output is 255 digest blocks (8,160, 12,240 and 16,320 bytes, respectively). HKDF derives keying material; it is not a password-hardening function.",
         "All three variants agree with independent extract and expand references, including empty salt/info, output length zero and the maximum output. RFC 5869 case 1 was exercised. Six scalar expand timing executions detected no timing difference, and CBMC verified the selected oversized-expand and undersized-extract rejection contracts."),
 "PBMAC1":("PBMAC1 password-based message authentication","PBKDF2-HMAC and PBMAC1 SHA-256/384/512",
         "RFC 8018 defines PBKDF2 and PBMAC1; RFC 9879 specifies the applicable PBMAC1 profile. QSC implements password-based derivation followed by HMAC, with a derived key of up to 64 bytes and a public iteration-count policy. Password entropy and work factor govern resistance to password guessing; authenticated output does not establish password strength.",
         "All three variants agree with independent PBKDF2 and HMAC references over 18 parameter sets per variant; streaming, verification, wrong tags, wrong lengths, state rejection and iteration/key-length limits were exercised. Four scalar PBMAC1 timing executions (SHA-256 and SHA-512), selected bounded rejection verification and 100,000 bounded fuzz executions support the evaluated contracts. PBMAC1-SHA-384 timing and X.509 integration remain separately scoped.")
}
claims=[]
app=[]
deps=[]
for subject,(name,aliases,design,assessment) in subjects.items():
    tids=[tid for tid,ex in tests.items() if any(x["subject_id"]==subject for x in ex)]
    func=[t for t in tids if "-FUNC-" in t]
    claims.append({"claim_id":f"QSA-02-{subject}-CL-FUNC","subject_id":subject,
        "property":"functional","statement":assessment,"scope":aliases+"; evaluated profiles and fixed test domains",
        "evidence_class":"executed","status":"reviewed_scoped","test_ids":func,
        "supporting_test_ids":func,"record":"Components/SHA2/Results/claims.json",
        "review_status":"reviewed_scoped","source_commit":BASE})
    for disc in ("timing","cbmc","binsec","fuzz","performance"):
        ids=[tid for tid in tids if any(x["discipline"]==disc and x["subject_id"]==subject for x in tests[tid])]
        if ids:
            app.append({"subject_id":subject,"discipline":disc,"classification":"applicable",
                        "evidence_status":"scoped_recorded","reason":"Only named tested target scope; see individual records.",
                        "test_ids":ids,"source_commit":BASE,"record":"Components/SHA2/Results/applicability.json"})
    for disc,status,reason in (
        ("functional","reviewed_scoped","Independent references, published vectors and named state/API tests."),
        ("binary","scoped_recorded_review_held","Release byte reconciliation and scoped comparison/erasure leaf review; full transitive semantic review held."),
        ("coverage","scoped_recorded_review_held","GCC functions executed; remaining branches and counter paths recorded."),
        ("static","scoped_recorded","GCC 14 diagnostics in eight profiles; no diagnostics in retained SHA2/PBMAC1 logs."),
        ("thread","not_executed","Caller-owned contexts; no TSan or independent-context concurrency execution in this campaign."),
        ("platform_extensions","not_executed","MSVC accelerated, 32-bit and big-endian profiles not executed."),
        ("design","standardized_basis","Standard construction basis; no new general cryptographic security theorem.")):
        app.append({"subject_id":subject,"discipline":disc,"classification":"applicable",
                    "evidence_status":status,"reason":reason,"test_ids":func if disc=="functional" else [],
                    "source_commit":BASE,"record":"Components/SHA2/Results/applicability.json"})
    deps.append({"subject":subject,"upstream":"Utilities","property":"Memory, integer, configuration and erasure contracts",
        "record":None,"source_commit":BASE,"upstream_source_commit":None,
        "condition":"Accept QSA-13A with compatible source, compiler, ISA and API contracts.",
        "status":"upstream_qualification_not_accepted"})
    if subject!="SHA2":
        deps.append({"subject":subject,"upstream":"SHA2" if subject=="HMAC" else "HMAC",
                     "property":"Underlying compression and keyed authentication",
                     "record":"Components/SHA2/Results/results.json","source_commit":BASE,
                     "upstream_source_commit":BASE,"condition":"Same source and evaluated profile; no blanket inheritance.",
                     "status":"scoped_evidence_available"})
    claims.append({"claim_id":f"QSA-02-{subject}-CL-BOUNDARY","subject_id":subject,
        "property":"acceptance","statement":"Full transitive semantic and utility-dependent acceptance held.",
        "scope":aliases,"evidence_class":"unverified","status":"held","test_ids":[],
        "supporting_test_ids":[],"record":"Components/SHA2/Results/claims.json",
        "review_status":"pending","source_commit":BASE})
put(R/"claims.json",{"schema_version":"1.0","component":"SHA2","claims":claims})
put(R/"applicability.json",{"schema_version":"1.0","component":"SHA2","entries":app})
put(R/"dependency-map.json",{"schema_version":"1.0","component":"SHA2","dependencies":deps})

covtable=["| GCC profile | SHA-2 functions | SHA-2 lines | SHA-2 branch outcomes | PBMAC1 functions | PBMAC1 lines | PBMAC1 branch outcomes |",
          "|---|---:|---:|---:|---:|---:|---:|"]
for backend in sorted({x["backend"] for x in coverage}):
    h=next(x for x in coverage if x["backend"]==backend and x["module"]=="sha2")
    p=next(x for x in coverage if x["backend"]==backend and x["module"]=="pbmac1")
    covtable.append("| "+backend+" | "+" | ".join(f"{x[0]}/{x[1]}" for x in
        [h["functions"],h["lines"],h["branch_outcomes"],p["functions"],p["lines"],p["branch_outcomes"]])+" |")
md(S/"README.md",f"""# SHA-2 family analytical review | QSA-02

[Component report](../README.md) · [Results](../Results/README.md) · [Binary inventory](release-inventory.json) · [Source identity](source-identity.json)

## Release identity and semantic review

All 17 retained release and sanitizer identities match the execution records. Independent ELF/PE address-to-file reconciliation matches {metrics['instruction_byte_rows']:,} recognized disassembly instruction rows and {metrics['instruction_bytes']:,} bytes with zero mismatches. The inventory preserves both executable hashes, disassembly hashes, symbol regions and the comparison/erasure instruction rows.

The inspected comparison and erasure leaves total {metrics['comparison_erasure_leaf_rows']:,} recognized rows (including alignment rows). The scalar comparison bodies accumulate byte differences over the public length. SIMD forms use fixed-size loads, lane comparison or XOR, reduction and scalar tails controlled by public lengths. Conditional selections and final equality materialize the result without a mismatch-position early return in the inspected leaves. The GCC scalar and ARM erasure bodies retain zero-byte stores; Clang x86 retains unrolled byte stores with a public remainder; MSVC retains a zeroing REP STOS byte loop. These findings are limited to the named retained leaf bodies, with valid buffers, public extent and fixed address assumptions. They are not a complete proof of all call paths, memory residency, compiler variants or microarchitectural instruction latency. The broader QSA-13A utility qualification remains separate.

SHA-256 and SHA-512 use fixed schedules and public length-controlled processing; the HMAC and derivation compositions use public key lengths, output lengths and iteration counts. Selected scalar BINSEC targets provide additional relational evidence. Accelerated SHA-2 compression paths and keyed interprocedural machine-code semantics are not fully accepted by this leaf review.

## Coverage and static diagnostics

{chr(10).join(covtable)}

All compiled instrumented functions executed. The GCC analyzer logs for SHA2 and PBMAC1 are empty in all eight GCC profiles. The same 16 SHA-2 and one PBMAC1 uncovered source lines recur. SHA2 lines 126–127, 1120–1121 and 1344–1345 are finalization full-buffer defensive paths; normal update drains full blocks. Lines 1029–1030 and 1254–1255 cover the SHA-384/512 high-length carry; normal test messages do not reach the 2^61-byte boundary. The short-expand branch paths at lines 2885, 2998 and 3112 are unreachable on a second iteration under the single-block branch condition. Null zero-length IKM replacement paths at 2953, 3067 and 3181 were not exercised by the main reference fixture. PBMAC1 line 222 is cleanup on a rejected update after successful initialization. These dispositions identify coverage limitations, not proof of unreachability for arbitrary state. Targeted high-counter/empty-IKM and documented rejection qualification remains a possible supplemental action.

The eight GCC profiles report roughly 76% of branch outcomes taken. No 100% branch coverage claim is made. See [coverage records](../Results/coverage.json) for exact numerators and denominators.

## Historical ACVTS Demo reconciliation

The November 2026 QSC-ACVP manifest reports successful Demo sample verdicts for three SHA-2, three HMAC, PBKDF and KDA-HKDF targets (22 vector sets). Source comparison and exact historical session links are in [ACVTS reconciliation](acvts-reconciliation.json). These are historical source-pinned records, not new sessions, a PBMAC1 server test or CAVP/CMVP certificates. No unconditional inheritance is asserted.

## Acceptance

Scoped execution evidence is positive. Full accelerated/interprocedural semantic acceptance, unexecuted platform and lifecycle cases, complete historical adapter reconciliation and QSA-13A inheritance remain held. No production code was changed, and no new qualification test was executed during evidence packaging.
""")
rows=["| Measure | Recorded outcome |","|---|---:|"]+[f"| {k.replace('_',' ')} | {v:,} |" if isinstance(v,int) else f"| {k.replace('_',' ')} | {v:.6f} |" for k,v in metrics.items()]
test_table=["| Test ID | Discipline | Indexed observations |","|---|---|---:|"]
for tid,ex in sorted(tests.items()):
    test_table.append(f"| [{tid}](Tests/{tid}.json) | {ex[0]['discipline']} | {len(ex)} |")
archive_table=["| Original archive | Digest | Entries checked |","|---|---|---:|"]
for r in records:
    archive_table.append(f"| [{r['name']}](Archives/github-actions-artifact-{r['artifact_id']}.zip) | {r['digest'][7:19]}… | {r['internal_manifest_entries_verified']} |")
md(R/"README.md",f"""# QSA-02 primary evidence and test index

[Family report](../README.md) · [Analysis](../Analysis/README.md) · [Results](results.json) · [Claims](claims.json) · [Applicability](applicability.json) · [Artifact register](artifacts.json) · [Coverage](coverage.json) · [Timing](timing.json) · [Formal](formal.json) · [Performance](performance.json)

Source: [{BASE}]({REPO}/commit/{BASE}); qualification: [{QUAL}]({REPO}/commit/{QUAL}); [Actions run]({REPO}/actions/runs/{RUN}).

{chr(10).join(rows)}

Counts distinguish target executions, controls, repeated profiles and property checks. Original machine-readable results are retained per artifact in Executions; the archive register identifies exact primary members and full SHA-256 digests. The preflight ZIP has no internal manifest; its GitHub digest and all member hashes are retained. The original SHA-NI infrastructure interruption is superseded by the passing targeted retry, as documented in [retention inventory](retention-inventory.json).

## Individual records

{chr(10).join(test_table)}

## Original retained archives

{chr(10).join(archive_table)}
""")

for subject,(name,aliases,design,assessment) in subjects.items():
    folder=A/"Components"/subject
    link="Results/" if subject=="SHA2" else "../SHA2/Results/"
    analysis="Analysis/README.md" if subject=="SHA2" else "../SHA2/Analysis/README.md"
    family="" if subject=="SHA2" else "[Shared SHA-2 family qualification](../SHA2/README.md) · "
    related=" · ".join(f"[{s}](../{s}/README.md)" for s in subjects if s!=subject)
    subject_tests=[tid for tid,ex in sorted(tests.items()) if any(x["subject_id"]==subject for x in ex)]
    ids="\n".join(f"- [{tid}]({link}Tests/{tid}.json)" for tid in subject_tests)
    md(folder/"README.md",f"""# {name} | QSA-02

**Status: implementation qualification complete; scoped evidence consolidated; full transitive acceptance held.**

{family}[Assurance catalogue](../../README.md) · {related} · [Primary evidence]({link}README.md) · [Analytical review]({analysis})

## Technology and standards basis

{aliases}.

{design}

[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) · [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) · [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) · [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) · [RFC 9879](https://www.rfc-editor.org/rfc/rfc9879)

## Final technical security assessment

{assessment}

The results support a positive assessment of the evaluated implementation against its standardized construction and API contracts. The shared release and sanitizer matrix spans GCC and Clang scalar, SHA-NI, AVX2/BMI2, AVX2/SHA-NI, AVX-512, ARM64 scalar and ARM SHA extensions, and MSVC Windows scalar. Timing and formal models are narrower scalar targets. No timing nondetection or bounded model result is presented as a universal constant-time or correctness proof. See the [analytical review]({analysis}) for explicit coverage and dependency dispositions.

## Qualification results and reproduction

The family campaign completed 39/39 intended jobs after a targeted infrastructure retry. All 39 original primary evidence archives are retained with matching GitHub digests and 922 independently verified internal manifest entries. The 17 implementation profiles completed 34 release/instrumented builds and 442 named group executions, plus 104 coverage group executions. See the [shared results]({link}results.json), [coverage]({link}coverage.json), [timing]({link}timing.json), [formal verification]({link}formal.json), [performance]({link}performance.json), and [claims]({link}claims.json). Family totals are shared and must not be summed over these four pages.

Source: [{BASE}]({REPO}/commit/{BASE}) · [Qualification revision]({REPO}/commit/{QUAL}) · [Original workflow]({REPO}/blob/{QUAL}/.github/workflows/assurance-sha2.yml) · [Campaign]({REPO}/actions/runs/{RUN}).

## Individual evidence records

{ids}

## Scope

The [applicability register]({link}applicability.json) identifies evaluated and remaining disciplines. Full dependency acceptance awaits QSA-13A. Historical NIST ACVTS Demo results remain tied to their recorded source and configuration. Separate X.509 encoded-profile qualification is not implied by the PBMAC1 API tests.
""")
    if subject!="SHA2":
        put(folder/"component.json",{"schema_version":"1.0","id":subject,"family":"SHA2",
            "source_commit":BASE,"shared_results":"../SHA2/Results/results.json",
            "shared_analysis":"../SHA2/Analysis/README.md"})

# Extend only the canonical catalogue; preserve previous entries and historical metrics.
idx=read(A/"index.json")
require(not any(c["id"] in subjects for c in idx["components"]),"SHA-2 already present; refusing duplicate integration")
for subject,(name,aliases,_,_) in subjects.items():
    idx["components"].append({"id":subject,"name":name,"aliases":aliases,"scope":aliases+"; see QSA-02 profile and applicability records",
        "source_commit":BASE,"assurance_commit":QUAL,"publication_status":"scoped_evidence_integrated_final_acceptance_held",
        "readme":f"Components/{subject}/README.md","results":"Components/SHA2/Results/results.json",
        "test_index":"Components/SHA2/Results/README.md","claims":"Components/SHA2/Results/claims.json",
        "coverage":"Components/SHA2/Results/coverage.json","artifacts":"Components/SHA2/Results/artifacts.json",
        "applicability":"Components/SHA2/Results/applicability.json","analysis":"Components/SHA2/Analysis/README.md",
        "dependencies":"Components/SHA2/Results/dependency-map.json","integrity":"Components/SHA2/SHA256SUMS",
        "record_path_base":"Components/SHA2/","shared_campaign":"QSA-02"})
    idx.setdefault("source_commits_by_subject",{})[subject]=BASE
idx["families"].append({"id":"SHA2-family","readme":"Components/SHA2/README.md",
                        "components":list(subjects),"archive_status":"retained_scoped",
                        "archive_index":"Components/SHA2/Results/artifacts.json"})
for tid in sorted(tests):
    require(tid not in idx["tests"],f"Duplicate test ID {tid}")
    idx["tests"][tid]=rel(TEST/(tid+".json"))
idx.setdefault("derived_metrics_by_subject",{})["SHA2-family"]=metrics
idx["publication_date"]="2026-12-14"
put(A/"index.json",idx)
for filename,key,entries in (("claims.json","claims",claims),("applicability.json","entries",app),
                             ("dependency-map.json","dependencies",deps)):
    j=read(A/filename)
    j[key].extend(entries)
    put(A/filename,j)
integrity=read(A/"integrity-review.json")
integrity["sha2"]={"integration_date":"2026-12-14","tested_source":BASE,
                   "qualification_revision":QUAL,"campaign_run_id":RUN,"metrics":metrics,
                   "archive_register":"Components/SHA2/Results/artifacts.json",
                   "component_manifest":"Components/SHA2/SHA256SUMS",
                   "scope":"Primary archive and binary integrity, scoped analytical review; full acceptance held."}
integrity["indexed_test_ids"]=len(idx["tests"])
integrity["indexed_execution_records"]+=metrics["indexed_execution_records"]
integrity.setdefault("open_items",[]).append("QSA-02: full transitive binary semantics, selected coverage gaps, unexecuted platform/concurrency targets and QSA-13A inheritance held.")
put(A/"integrity-review.json",integrity)
catalogue=(A/"README.md").read_text()
newrows="\n".join(f"| {name} | {aliases} | 39/39 shared QSA-02 jobs successful; scoped evidence integrated | [Report](Components/{subject}/README.md) · [Test index](Components/SHA2/Results/README.md) |" for subject,(name,aliases,_,_) in subjects.items())
marker="\n\n[Consolidated Keccak family report]"
require(marker in catalogue,"Catalogue insertion point missing")
catalogue=catalogue.replace(marker,"\n"+newrows+marker,1)
catalogue=catalogue.replace("Across the seven component pages, 307 stable test identifiers resolve to 1,885 indexed execution records",
    f"Across the original seven component pages, 307 stable test identifiers resolve to 1,885 indexed execution records; the shared QSA-02 campaign adds {metrics['stable_test_ids']} stable identifiers and {metrics['indexed_execution_records']:,} indexed evidence records")
summary=f"""### SHA-2 family qualification (QSA-02)

All 39 intended jobs completed following a targeted infrastructure retry. SHA-2, HMAC, HKDF and PBMAC1 share a source-pinned qualification matrix and independently discoverable component reports. [Results](Components/SHA2/Results/README.md) · [Analytical review](Components/SHA2/Analysis/README.md) · [Primary artifacts](Components/SHA2/Results/artifacts.json).

{chr(10).join(rows)}

"""
marker="## Verification disciplines and test discovery"
require(marker in catalogue,"Discipline insertion point missing")
catalogue=catalogue.replace(marker,summary+marker,1)
md(A/"README.md",catalogue)
top=(ROOT/"README.md").read_text()
marker=" · [CSX extended analytical review](Assurance/Components/CSX/Extended-Analysis/README.md)"
require(marker in top,"Root discovery marker missing")
top=top.replace(marker,marker+" · [SHA-2 family](Assurance/Components/SHA2/README.md) · [HMAC](Assurance/Components/HMAC/README.md) · [HKDF](Assurance/Components/HKDF/README.md) · [PBMAC1](Assurance/Components/PBMAC1/README.md)",1)
top=top.replace("consolidates the AES, SHA-3/Keccak, SHAKE, cSHAKE, KMAC, RCS and CSX campaigns.",
    "consolidates the AES, SHA-3/Keccak, SHAKE, cSHAKE, KMAC, RCS, CSX and SHA-2 family campaigns.")
top=top.replace("[307 stable test identifiers](Assurance/index.json) and 1,885 indexed execution records",
    f"[{len(idx['tests'])} stable test identifiers](Assurance/index.json) and {integrity['indexed_execution_records']:,} indexed execution records")
md(ROOT/"README.md",top)

# Component and canonical integrity manifests cover exact published bytes. Preserve
# unrelated historical entries, replacing only the intentionally modified files.
component_files=sorted(p for p in C.rglob("*") if p.is_file() and p.name!="SHA256SUMS")
md(C/"SHA256SUMS","\n".join(f"{sha(p.read_bytes())}  {comp(p)}" for p in component_files))
manifest=A/"SHA256SUMS"
prior={}
for line in manifest.read_text().splitlines():
    if line.strip():
        h,p=line.split("  ",1)
        prior[p]=h
changed=[A/x for x in ("README.md","index.json","claims.json","applicability.json","dependency-map.json","integrity-review.json")]
for subject in subjects:
    changed.extend(p for p in (A/"Components"/subject).rglob("*") if p.is_file())
for p in changed:
    prior[rel(p)]=sha(p.read_bytes())
md(manifest,"\n".join(f"{h}  {p}" for p,h in sorted(prior.items())))
for p in changed:
    require(prior[rel(p)]==sha(p.read_bytes()),f"Publication manifest {p}")
for subject in subjects:
    for path in re.findall(r"\]\(([^)]+)\)",(A/"Components"/subject/"README.md").read_text()):
        if not path.startswith("http"):
            require(((A/"Components"/subject)/path.split("#")[0]).exists(),f"Missing link {path}")
print(json.dumps(metrics,indent=2))
print("QSA-02 publication generation complete")
