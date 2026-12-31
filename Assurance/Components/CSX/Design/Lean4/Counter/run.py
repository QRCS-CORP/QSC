"""
/* 2020-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

QSA-LEAN-04. Check CSX-03 in the pinned workspace. Reuse the shared qualification.
"""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys

QSC = Path(os.environ["GITHUB_WORKSPACE"]) / "qsc"
TEMP = Path(os.environ["RUNNER_TEMP"])
OUT = TEMP / "qsa-lean-04-counter"
BUILD = TEMP / "keys-build"
HERE = Path(__file__).resolve().parent
COMMON = QSC / "Assurance/Common/Toolchain/Lean4"
WORKFLOW = ".github/workflows/assurance-qsa-lean-04-counter.yml"
EXPORT = "QRCS.CSX.counterStream"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(*args):
    return subprocess.check_output(args, text=True).strip()


def record(name, data):
    (OUT / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def check_counter_source(qsc, lean_files):
    """Check the pinned counter and transform paths without running C or prior tests."""
    import re

    def check(ok, label):
        if not ok:
            raise ValueError("CSX-03 source correspondence failed for " + label)

    def compact(text):
        return "".join(text.split())

    def source(name):
        return re.sub(r"/\*.*?\*/", "", (qsc / "Source/QSC" / name).read_text(), flags=re.S)

    def body(name):
        matches = re.findall(r"^\w[\w ]+ " + name + r"\([^;{]+\)\s*\{(.*?)^\}", c, re.M | re.S)
        check(len(matches) == 1, name)
        return compact(matches[0])

    c, h, sha = map(source, ["csx.c", "csx.h", "sha3.h"])
    check("#if!defined(QSC_CSX_AUTHENTICATED)#defineQSC_CSX_AUTHENTICATED#endif" in compact(h),
          "authenticated profiles")
    check("#ifdefined(QSC_CSX_EXTENDED_ROUND_COUNTS)#defineCSX_ROUND_COUNT40UL"
          "#else#defineCSX_ROUND_COUNT20UL#endif" in compact(c), "profile selection")
    for key, width in {"BLOCK": 128, "MAC": 64, "NONCE": 16, "STATE": 16}.items():
        check(re.findall(r"^#define QSC_CSX_" + key + r"_SIZE (\d+)U$", h, re.M) == [str(width)], key)
    check("uint64_tstate[QSC_CSX_STATE_SIZE];" in compact(h) and "uint64_tcounter;" in compact(h)
          and "#defineQSC_KECCAK_512_RATE72U" in compact(sha), "word and rate widths")
    check("ctx->counter=0U;" in body("qsc_csx_initialize") and
          "ctx->counter=UINT64_MAX;" in body("qsc_csx_dispose"), "byte count initial and disposed")
    check(body("csx_transform_valid") == compact("""
        uint64_t blocks; bool res;
        res = length != 0U && length < UINT64_MAX - ctx->counter;
        #if defined(QSC_CSX_AUTHENTICATED)
        res = res && ctx->kstate.position < QSC_KECCAK_512_RATE &&
              (finalize == false || length <= SIZE_MAX - QSC_CSX_MAC_SIZE);
        #else
        (void)finalize;
        #endif
        blocks = (uint64_t)(length / QSC_CSX_BLOCK_SIZE) + (uint64_t)(length % QSC_CSX_BLOCK_SIZE != 0U);
        res = res && (ctx->state[13U] != UINT64_MAX || blocks <= UINT64_MAX - ctx->state[12U]);
        return res;
    """), "complete admission predicate")
    nonce = ("qsc_intutils_le64to8(nonce,ctx->state[12U]);"
             "qsc_intutils_le64to8(nonce+sizeof(uint64_t),ctx->state[13U]);")
    check(nonce in body("qsc_csx_store_nonce"), "nonce order")
    transform = "csx_transform(ctx,output,input,length);"
    for name, flag, calls in [("qsc_csx_transform", "true", 2), ("qsc_csx_extended_transform", "finalize", 3)]:
        auth = body(name).split("#else")[0]
        start = ("QSC_ASSERT(ctx!=NULL);QSC_ASSERT(output!=NULL);QSC_ASSERT(input!=NULL);boolres;res=false;"
                 "if(ctx!=NULL&&output!=NULL&&input!=NULL&&csx_transform_valid(ctx,length," + flag + ")){"
                 "#ifdefined(QSC_CSX_AUTHENTICATED)uint8_tncopy[QSC_CSX_NONCE_SIZE]={0U};" +
                 nonce.replace("nonce", "ncopy") + "ctx->counter+=length;csx_mac_update(ctx,ncopy,sizeof(ncopy));"
                 "if(ctx->encrypt){" + transform)
        check(auth.startswith(start) and auth.count(transform) == calls and auth.count("ctx->counter") == 1,
              name + " guard and count before transformation")
        check("csx_finalize(ctx,output+length);" in auth and auth.count("if(finalize==true)") == 2*(calls-2)
              and "if(qsc_intutils_verify(code,input+length,QSC_CSX_MAC_SIZE)==0U){" + transform in auth,
              name + " checkpoint offsets")
    check(body("csx_increment") == "++ctx->state[12U];if(ctx->state[12U]==0U){++ctx->state[13U];}",
          "scalar carry")
    loop = body("csx_transform")
    check(loop.endswith(compact("""
        #endif
        while (length >= QSC_CSX_BLOCK_SIZE) {
            csx_permute_p1024c(ctx,tmp); qsc_memutils_xor(tmp,input+oft,QSC_CSX_BLOCK_SIZE);
            qsc_memutils_copy(output+oft,tmp,QSC_CSX_BLOCK_SIZE); csx_increment(ctx);
            oft += QSC_CSX_BLOCK_SIZE; length -= QSC_CSX_BLOCK_SIZE;
        }
        if (length != 0U) {
            csx_permute_p1024c(ctx,tmp); csx_increment(ctx);
            qsc_memutils_xor(tmp,input+oft,length); qsc_memutils_copy(output+oft,tmp,length);
        }
        qsc_memutils_secure_erase(tmp,sizeof(tmp));
    """)), "scalar blocks and partial tail")
    for bits, lanes, macro, suffix in [(512, 8, "CSX_AVX512_BLOCK", ""), (256, 4, "CSX_AVX2_BLOCK", "x")]:
        mm = f"_mm{bits}_"
        add = f"csx_increment{bits}(&ctxw.state[12U],&ctxw.state[13U]," + mm + "set"
        offsets = ",".join(map(str, range(lanes)))
        check(f"#define{macro}({lanes}U*QSC_CSX_BLOCK_SIZE)" in compact(c) and
              add + f"_epi64{suffix}({offsets}));while(length>={macro}){{csx_permute_p{lanes}x1024h(&ctxw);" in loop
              and add + f"1_epi64{suffix}({lanes}));oft+={macro};length-={macro};}}" in loop, macro)
        for limb in [12, 13]:
            check(mm + f"storeu_si{bits}((__m{bits}i*)ctrblk,ctxw.state[{limb}U]);"
                  f"ctx->state[{limb}U]=qsc_intutils_le8to64((ctrblk+{(lanes-1)*8}U));" in loop, "stored lane")
        carry = body(f"csx_increment{bits}")
        end = ("carry=_mm512_cmplt_epu64_mask(*low,previous);"
               "*high=_mm512_mask_add_epi64(*high,carry,*high,_mm512_set1_epi64(1));" if bits == 512 else
               "carry=_mm256_cmpgt_epi64(_mm256_xor_si256(previous,sign),_mm256_xor_si256(*low,sign));"
               "*high=_mm256_sub_epi64(*high,carry);")
        check(carry.endswith("previous=*low;*low=" + mm + "add_epi64(*low,increment);" + end)
              and (bits == 512 or "sign=_mm256_set1_epi64x(INT64_MIN);" in carry), macro + " carry")
    check("while(length>=2U*QSC_CSX_BLOCK_SIZE){next=ctx->state[12U]+1U;"
          "high=ctx->state[13U]+(uint64_t)(next==0U);"
          "state[12U]=vcombine_u64(vcreate_u64(ctx->state[12U]),vcreate_u64(next));"
          "state[13U]=vcombine_u64(vcreate_u64(ctx->state[13U]),vcreate_u64(high));"
          "csx_permute_p2x1024_arm(state,stream);" in loop and
          "csx_increment(ctx);csx_increment(ctx);oft+=2U*QSC_CSX_BLOCK_SIZE;length-=2U*QSC_CSX_BLOCK_SIZE;}"
          in loop, "ARM pair carry and advance")
    ref = (qsc / "Assurance/Components/CSX/References/reference.py").read_text()
    check(compact("""
        self.mac.update(self.nonce.to_bytes(16,"little"))
        out=bytearray()
        for i in range(0,len(msg),128):
            words=struct.unpack("<16Q",self.key+INFO[:32]+self.nonce.to_bytes(16,"little")+INFO[32:])
            out.extend(x^y for x,y in zip(msg[i:i+128],block(words,self.rounds)))
            self.nonce+=1
        self.total+=len(msg)
    """) in compact(ref), "reference nonce, XOR and byte count")
    return {"block_bytes": 128, "tag_bytes": 64, "rate": 72, "counter_lanes": [12, 13],
            "word_bits": 64, "batch_widths": [1, 2, 4, 8], "rounds": [20, 40]}


def prerequisites(home, claims, register):
    """Bind the checked claims, reviews and retained ZIPs without running any old theorem."""
    import hashlib
    import json

    def digest(f):
        return hashlib.sha256(f.read_bytes()).hexdigest()

    pins = [("Core", "b19db357581aea5ee8da28405384c7b31837081f0de52fd91993f93599ba6504"),
            ("Keys", "ac77c2d1f34ff001a187af1fffb7f92ea93f37c33ce9aed8072864e5ca4dd43c")]
    evidence = []
    for i, (folder, pin) in enumerate(pins):
        base = home / folder
        doc = base / "Results/evidence-review.json"
        prior = json.loads(doc.read_bytes())
        target = register["components"]["CSX"]["objectives"][i]
        credit = claims["construction_objectives"][i]
        artifact = prior["artifact"]
        if not (digest(doc) == pin and
                credit["id"] == target["id"] == prior["objective"] and
                credit["disposition"] == "checked exact" and credit["type"] == prior["type"] and
                credit["statement"] == target["statement"] == prior["statement"] and
                credit["declaration"] == target["declaration"] == prior["declaration"] and
                prior["profiles"] == credit["profiles"] == claims["profiles"] and
                credit["run_id"] == prior["run_id"] and credit["artifact_id"] == artifact["id"] and
                prior["source_commit"] == register["source_commit"] and
                digest(base / "plan.json") == prior["plan_sha256"] and
                digest(base / "Results" / artifact["path"]) == artifact["sha256"] == credit["artifact_sha256"]):
            raise ValueError("CSX-03 prerequisite mismatch in " + folder)
        for path, sha256 in prior["verified_inputs"].items():
            if path.endswith(".lean") and digest(base / path.split("/")[-1]) != sha256:
                raise ValueError("Prior Lean file changed " + path)
        evidence.append({"id": credit["id"], "run_id": prior["run_id"], "review_sha256": pin,
                         "artifact_sha256": artifact["sha256"], "measured_commit": prior["measured_commit"]})
    return evidence


def projected(root):
    """Reuse exactly the named computational definitions. No earlier proofs or audits."""
    import re
    picks = {
        "Core/CsxMix": "Word State Octet change",
        "Core/CsxScalar": "Op shiftOr writeOp run",
        "Core/CsxSchedule": "schedule",
        "Core/CsxProfile": "Profile rounds iterations loop core",
        "Core/CsxBytes": "leByte leWord serialize",
        "Core/CsxOutput": "outputWords outputBlock",
        "Keys/CsxLoad": "Key Nonce codeBytes csxInfo loadLE loadSource loadKey",
        "Keys/CsxSqueeze": "Octets atOffset",
    }
    chunks = ["import Std", "/-! CSX-03. Retained CSX-01 and CSX-02 definitions for the pre-increment stream. -/",
              "set_option autoImplicit false", "namespace QRCS.CSX.Counter.Pinned"]
    for stem, names in picks.items():
        text = (root / (stem + ".lean")).read_text()
        chunks.append("-- " + stem + ".lean")
        for name in names.split():
            definition, = re.findall(r"^(?:abbrev|def|inductive) " + name + r"\b[^\n]*(?:\n [^\n]*)*", text, re.M)
            chunks.append(definition)
    chunks.append("end QRCS.CSX.Counter.Pinned")
    return "\n\n".join(chunks) + "\n"


def inputs():
    """Check pinned manifests and retained qualification without executing its controls."""
    for name, digest in {
        "objectives.json": "3edbfd4ace076dfbf402995621bdaaec4452b2bf6cb6d34dfc2e6bc0ac8b28d2",
        "qualification.json": "7742bd6bdb28e76c450d7254f813a5c48600d2966721b3e1e0d5c0b343146305",
        "Results/qualification-review.json": "02f604142e3f4cb23a80e094ad2aa3bd4a5e96c040c129996ad4ad10ac2271b6",
    }.items():
        require(sha(COMMON / name) == digest, "Changed shared input " + name)
    fixed = json.loads((COMMON / "objectives.json").read_text())
    require(sha(COMMON / "inventory.json") == fixed["inventory_sha256"], "Changed inventory")
    inventory = json.loads((COMMON / "inventory.json").read_text())["components"]["CSX"]
    source = dict(inventory["source_blobs"])
    source["Source/QSC/intutils.c"] = "895963ef2f691fdec5f566944fe12396e5c2dc57"
    source["Source/QSC/sha3.c"] = "a42c0a178acd2e51a99ccbce910b4d9a2ea492d7"
    source["Source/QSC/sha3.h"] = "679e3c307e38e5b7d50224b327b6eb01a63bd65d"
    component = QSC / "Assurance/Components/CSX"
    claims = json.loads((HERE.parent / "claims.json").read_bytes())
    require(claims["source_commit"] == fixed["source_commit"] and
            claims["profiles"] == fixed["components"]["CSX"]["profiles"] == ['CSX-512/20', 'CSX-512/40'] and
            claims["module"] == "CSX.lean" and
            claims["module_sha256"] == "d987efe57e35ab40677f5547ec5baccf37bf4fa7bf34dee6462e6b314e34da15",
            "Supporting analysis or profile drift")
    correspondence = {path: inventory["verified_sha256"][path] for path in
                      ['References/reference.py', 'Design/RECONCILIATION.md', 'Design/Proofs/model.py']}
    correspondence["Design/Lean4/CSX.lean"] = claims["module_sha256"]
    for path, digest in correspondence.items():
        require(sha(component / path) == digest, "Reference drift " + path)
    for path, blob in source.items():
        require(read("git", "-C", QSC, "rev-parse", "HEAD:" + path) == blob, "Source drift " + path)
        require(read("git", "-C", QSC, "hash-object", path) == blob, "Working copy drift " + path)
    row = fixed["components"]["CSX"]["objectives"][2]
    plan = json.loads((HERE / "plan.json").read_text())
    require(plan["standard"] == "QRCS-LEAN-1.0" and
            plan["campaign"] == fixed["components"]["CSX"]["phase"] == "QSA-LEAN-04" and
            plan["profiles"] == claims["profiles"], "Unexpected standard or campaign")
    require(plan["objective"] == row["id"] == "CSX-03" and
            plan["declaration"] == row["declaration"] == EXPORT, "Unexpected export")
    require(plan["imports"] == ["Std"] and plan["dependencies"] == [] and
            plan["source_blobs"] == source and row["class"] == "exact" and
            row["requires"] == ["CSX-01", "CSX-02"],
            "Unexpected CSX-03 model or source pins")
    require(plan["correspondence"] == correspondence and plan["assumptions"] == [] and
            plan["type_context"] == "open QRCS.CSX.Counter", "Model correspondence mismatch")
    previous = prerequisites(HERE.parent, claims, fixed)
    require(previous == plan["prerequisites"] and [p["id"] for p in previous] == row["requires"],
            "Unexpected retained inputs")
    require(claims["construction_objectives"][2]["disposition"] == "unproved", "Already credited")
    expected = ['CtrBase', 'CtrModel', 'CtrLimbs', 'CtrGuard', 'CtrPad', 'CtrCalls', 'CtrHistory', 'CtrBridge', 'CtrSchedule', 'CtrExamples', 'CounterStream', 'Verify']
    domain = (
        'CSX-512/20 and CSX-512/40 with 32-bit or 64-bit size_t. Representable 128-bit starting '
        'counter, valid buffers, observed KMAC entry positions, nonempty payload per call and a '
        'representable successor. Matching admitted schedules use one profile, the same derived '
        'stream and initial cursor. Authentication decisions are outside the XOR layer.'
    )
    require(plan["modules"] == expected and plan["domain"] == domain,
            "Unexpected CSX-03 domain or module list")
    review = json.loads((COMMON / "Results/qualification-review.json").read_bytes())
    require(review["run_id"] == plan["qualification_run"] == 52838402273 and
            review["disposition"] == "qualified" and review["matched_controls"] == 7 and
            sha(COMMON / "Results" / review["artifact"]["path"]) == review["artifact"]["sha256"],
            "Qualification evidence mismatch")
    modules = plan["modules"]
    require(modules and modules[-1] == "Verify" and len(modules) == len(set(modules)) and
            all(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", m) for m in modules), "Invalid build order")
    require({WORKFLOW, str((HERE / "run.py").relative_to(QSC))} <= set(plan["files"]),
            "Missing runner inputs")
    archive = OUT / "inputs"
    archive.mkdir()
    shutil.copyfile(HERE / "plan.json", archive / "plan.json")
    lean_files = {}
    for path, digest in plan["files"].items():
        file = (QSC / path).resolve()
        require(file.is_relative_to(QSC) and sha(file) == digest, "Input mismatch " + path)
        if file.suffix == ".lean":
            require(file.stem not in lean_files, "Duplicate module " + path)
            lean_files[file.stem] = file
        if file.suffix in {".lean", ".py", ".yml"}:
            require(not (archive / file.name).exists(), "Duplicate archive name " + file.name)
            shutil.copyfile(file, archive / file.name)
    require(set(lean_files) == set(modules), "Module list mismatch")
    body = lean_files["CtrModel"].read_text().split("-/\n\n", 1)[1]
    require(body == projected(HERE.parent), "Retained definitions differ")
    params = check_counter_source(QSC, lean_files)
    print("CSX-03 verified guard, scalar and batched counter updates, XOR tails, reference and retained definitions.")
    imports = {"Std"}
    for module in modules:
        body = lean_files[module].read_text()
        require(all(m in imports for m in re.findall(r"^import\s+(\S+)", body, re.M)),
                "Unexpected import in " + module)
        require(not re.search(r"\b(sorry|admit|axiom|unsafe|extern|implemented_by|native_decide)\b", body),
                "Disallowed construct in " + module)
        imports.add(module)
    text = " ".join(lean_files["Verify"].read_text().split())
    prop = " ".join(plan["type"].split())
    require(prop and f"example : {prop} := {EXPORT}" in text and
            text.count("#print axioms " + EXPORT) == 1, "Missing registered type or audit")
    require(sum(p.read_text().count("#print axioms") for p in lean_files.values()) == 1,
            "Unexpected axiom reports")
    BUILD.mkdir()
    for file in lean_files.values():
        shutil.copyfile(file, BUILD / file.name)
    shutil.copyfile(COMMON / "qualification.json", OUT / "qualification.json")
    record("scope.json", {"source": fixed["source_commit"], "source_blobs": source,
                          "objective": row, "qualification_run": 52838402273,
                          "correspondence": correspondence,
                          "counter_parameters": params, "prerequisites": previous,
                          "counter_modules": modules, "prior_exports_retested": False,
                          "plan_sha256": sha(HERE / "plan.json")})
    return plan, json.loads((OUT / "qualification.json").read_text())


def prepare(plan, lock):
    """Install the verified release and limit the build to the requested import closure."""
    rev = read("git", "rev-parse", "HEAD")
    require(rev == lock["vcvio"]["commit"], "Workspace mismatch")
    require(read("git", "-C", QSC, "rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "Head mismatch")
    require(platform.machine() == lock["architecture"], "Host mismatch")
    for name in ["lean-toolchain", "lake-manifest.json"]:
        shutil.copyfile(name, OUT / name)
    deps = json.loads((OUT / "lake-manifest.json").read_text())["packages"]
    require({p["name"]: p["rev"] for p in deps} == lock["dependencies"], "Lake lock mismatch")
    release = lock["lean"]
    require(Path("lean-toolchain").read_text().strip() == "leanprover/lean4:v" + release["version"],
            "Toolchain mismatch")
    dist, prefix = TEMP / "lean.tar.zst", TEMP / "lean"
    prefix.mkdir()
    os.environ["PATH"] = str(prefix / "bin") + os.pathsep + os.environ["PATH"]
    with (OUT / "build.log").open("w") as log:
        def execute(*args):
            command = shlex.join([str(a) for a in args])
            print(command)
            print(command, file=log, flush=True)
            subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, check=True)

        execute("curl", "--proto", "=https", "--proto-redir", "=https", "--retry", "4",
                "--retry-all-errors", "--connect-timeout", "30", "-fsSL", release["url"], "-o", dist)
        require(sha(dist) == release["sha256"], "Compiler digest mismatch")
        print("Verified Lean SHA-256 " + release["sha256"], file=log, flush=True)
        execute("tar", "--zstd", "-xf", dist, "--strip-components=1", "-C", prefix)
        dist.unlink()
    # The model imports only the standard library bundled with the verified release.
    os.environ["LEAN_PATH"] = str(BUILD)
    actual = {p["name"]: p["rev"] for p in deps}
    lean = read("lean", "--version")
    require("version " + release["version"] + "," in lean, "Wrong Lean release")
    runner = {k: os.getenv(k) for k in ("GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA",
              "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "GITHUB_WORKFLOW_REF",
              "RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion")}
    record("environment.json", {"runner": runner, "host": platform.platform(), "python": sys.version,
           "vcvio": rev, "dependencies": actual, "imports": plan["imports"], "lean": lean, "lake": read("lake", "--version"),
           "lean_path": os.environ["LEAN_PATH"], "lean_sha256": release["sha256"]})


def prove(plan, lock):
    """Elaborate each listed input once, then audit the exact export and its dependencies."""
    entries = []
    for module in plan["modules"]:
        cmd = ["lean", "-DwarningAsError=true", "-o", module + ".olean", module + ".lean"]
        print(shlex.join(cmd))
        proc = subprocess.run(cmd, cwd=BUILD, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        log = proc.stdout
        print(log, end="")
        (OUT / (module + ".log")).write_text(log)
        entries.append({"module": module, "command": cmd, "exit": proc.returncode,
                        "sha256": sha(BUILD / (module + ".lean"))})
        record("commands.json", entries)
        require(proc.returncode == 0 and (BUILD / (module + ".olean")).is_file(), "Failed " + module)
        require(not re.search(r"\b(?:warning|error):", log), "Diagnostics from " + module)
        if module != "Verify":
            require(not log.strip(), "Unexpected output from " + module)
    report = " ".join(log.split())
    match = re.fullmatch("'" + re.escape(EXPORT) + r"' depends on axioms: \[([^\]]+)\]", report)
    if match:
        axioms = [s.strip() for s in match.group(1).split(",")]
    else:
        require(report == f"'{EXPORT}' does not depend on any axioms", "Missing or unexpected report")
        axioms = []
    require(len(set(axioms)) == len(axioms) and set(axioms) <= set(lock["allowed_axioms"]),
            "Unapproved dependencies " + repr(axioms))
    result = {"campaign": "QSA-LEAN-04", "objective": plan["objective"], "declaration": EXPORT,
              "type": plan["type"], "head": os.environ["GITHUB_SHA"], "axioms": sorted(axioms),
              "modules": plan["modules"], "shared_controls_executed": 0, "type_checked": True}
    record("results.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    OUT.mkdir()
    try:
        manifest, qualification = inputs()
        prepare(manifest, qualification)
        prove(manifest, qualification)
    finally:
        files = sorted(p for p in OUT.rglob("*") if p.is_file())
        (OUT / "SHA256SUMS").write_text("".join(
            sha(p) + "  " + str(p.relative_to(OUT)) + "\n" for p in files))
