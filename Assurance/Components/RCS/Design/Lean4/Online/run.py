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

QSA-LEAN-03. Check RCS-06 in the pinned workspace. Reuse the shared qualification.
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
OUT = TEMP / "qsa-lean-03-online"
BUILD = TEMP / "online-build"
HERE = Path(__file__).resolve().parent
COMMON = QSC / "Assurance/Common/Toolchain/Lean4"
WORKFLOW = ".github/workflows/assurance-qsa-lean-03-online.yml"
EXPORT = "QRCS.RCS.onlineSecurity"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(*args):
    return subprocess.check_output(args, text=True).strip()


def record(name, data):
    (OUT / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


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
    inventory = json.loads((COMMON / "inventory.json").read_text())["components"]["RCS"]
    source = inventory["source_blobs"]
    source.update({
        "Source/QSC/sha3.c": "a42c0a178acd2e51a99ccbce910b4d9a2ea492d7",
        "Source/QSC/sha3.h": "679e3c307e38e5b7d50224b327b6eb01a63bd65d",
        "Source/QSC/intutils.c": "895963ef2f691fdec5f566944fe12396e5c2dc57",
        "Source/QSC/intutils.h": "2625ccb78b16f9b578e0b46e8fbaba92cf109591",
        "Source/QSC/memutils.h": "52bc4232f1b62c9065c33fc8f9ebaa085917ed09"
    })
    component = QSC / "Assurance/Components/RCS"
    correspondence = {path: inventory["verified_sha256"][path]
                      for path in ["References/reference.py", "Design/RECONCILIATION.md", "Design/CHAINED-STATE-REVIEW.md"]}
    for path, digest in correspondence.items():
        require(sha(component / path) == digest, "Reference drift " + path)
    for path, blob in source.items():
        require(read("git", "-C", QSC, "rev-parse", "HEAD:" + path) == blob, "Source drift " + path)
        require(read("git", "-C", QSC, "hash-object", path) == blob, "Working copy drift " + path)
    row = fixed["components"]["RCS"]["objectives"][5]
    plan = json.loads((HERE / "plan.json").read_text())
    require(plan["objective"] == row["id"] == "RCS-06" and
            plan["declaration"] == row["declaration"] == EXPORT, "Unexpected export")
    expected_imports = ['Mathlib.Algebra.BigOperators.Ring.Finset',
             'Mathlib.Algebra.Order.BigOperators.Group.Finset', 'Mathlib.Algebra.Order.Field.Rat',
             'Mathlib.Data.Fintype.BigOperators', 'Mathlib.Data.Fintype.EquivFin',
             'Mathlib.Data.Fintype.Pi', 'Mathlib.Data.Set.Card', 'Mathlib.SetTheory.Cardinal.Finite',
             'Mathlib.Tactic.FieldSimp', 'Mathlib.Tactic.Linarith', 'Mathlib.Tactic.NormNum',
             'Mathlib.Tactic.Ring']
    require(plan["imports"] == expected_imports and plan["dependencies"] == plan["modules"][:42] and
            plan["source_blobs"] == source and row["class"] == "conditional" and
            row["requires"] == ["RCS-02", "RCS-03", "RCS-04"],
            "Unexpected RCS-06 model or source pins")
    assumptions = ['D bounds joint replacement of the derived round-key material and MAC key under one '
             'uniform master key.',
             'P bounds replacement of the profile-specific keyed 256-bit block permutation by a '
             'uniform permutation.',
             'O bounds replacement of the keyed retained-state tag interface by one consistent '
             'random full tag per distinct admitted checkpoint history.',
             'The three bounds apply to the respective simulations including their resource overhead '
             'and prefix processing in the shared Keccak environment.']
    domain = ('Finite adaptive classical strategies under a fixed profile, customization and public '
         'schedule. One uniform master, unique encryption session nonces and disjoint consumed '
         'counter intervals. Successful checkpoints retain the post-squeeze state. Full tags, '
         'external replay exclusion and plaintext quarantine. The online premise covers complete '
         'checkpoint histories and shared prefixes in the common Keccak environment.')
    require(plan["domain"] == domain and plan["correspondence"] == correspondence and
            plan["assumptions"] == assumptions and
            plan["type_context"] == "open QRCS.RCS.Model QRCS.RCS.Derivation QRCS.RCS.Counter QRCS.RCS.Record QRCS.RCS.Fresh QRCS.RCS.Online", "Model correspondence mismatch")
    # Match each prior proof, archive and imported helper to its exact retained bytes.
    prereq = plan["prerequisites"]
    claims = json.loads((HERE.parent / "claims.json").read_bytes())
    pins = [('Layout', 52901501224,
          '5ecebc0dea2e7fe450f30c1a1c66b49bd738920f019d16c87b4625e791e08ead'),
         ('Counter', 52905210657,
          'adc8859e808a49a357bf5daa856dce17f13c5964e98d33f11dcaf801d4e28266'),
         ('Record', 52908692065,
          '14c1ea2489e713eb2155d234a55f7075c165fa005c8f4af13c91e099f480ca53')]
    groups = {'Core': ['RcsByte', 'RcsLayout', 'RcsSub', 'RcsColumns', 'RcsRound', 'RcsSchedule'],
         'Layout': ['KeyProfile', 'KeySqueeze', 'KeyStore', 'KeyExtract', 'KeySchedule'],
         'Counter': ['CtrBase', 'CtrBytes', 'CtrLimbs', 'CtrLimits', 'CtrGuard', 'CtrPad',
                     'CtrCalls', 'CtrHistory', 'CtrRcs'],
         'Record': ['RecFrame', 'RecDecode', 'RecMac', 'RecFinish', 'RecTag', 'RecState', 'RecStep',
                    'RecHistory']}
    shared = [m for names in groups.values() for m in names]
    # RCS-05 contributes only reusable helpers. Its one-shot premise is not an online premise.
    reused = {'id': 'RCS-05',
         'run_id': 52910716834,
         'review_sha256': '122ba9af9837a0053f008ac08297e6d6f72673983ec379ffedd9669a6e27cbb7',
         'artifact_sha256': '1665dfcc8ec74a8cdd58d031e25556f1dd97835ec11f3b051b6fde0f27fe1214',
         'modules': ['FreshBase', 'FreshAuth', 'FreshIdeal', 'FreshPad', 'FreshBlind', 'FreshSwitch',
                     'FreshMass', 'FreshProduct', 'FreshInputs', 'FreshGame', 'FreshCost',
                     'FreshAudit', 'FreshView', 'FreshPremises']}
    new = ['OnlineChain', 'OnlineLink', 'OnlineGame', 'OnlinePermit', 'OnlineScript', 'OnlineAudit',
         'OnlinePolicy', 'OnlineCost', 'OnlinePremises', 'OnlineHybrid', 'OnlineBounds',
         'OnlineExample', 'OnlineSecurity', 'Verify']
    require(plan["helper_evidence"] == reused and plan["modules"] == shared + reused["modules"] + new,
            "Unexpected RCS-06 module list")
    require(len(prereq) == len(pins) == len(row["requires"]), "Prerequisite count")
    for i, (folder, run, pin) in enumerate(pins, 1):
        origin = HERE.parent / folder
        file = origin / "Results/evidence-review.json"
        item = prereq[i - 1]
        require(sha(file) == item["review_sha256"] == pin, "Review drift " + folder)
        prior = json.loads(file.read_bytes())
        credit = claims["construction_objectives"][i]
        artifact = prior["artifact"]
        require(credit["id"] == prior["objective"] == row["requires"][i - 1] == item["id"] and
                prior["class"] == "exact" and credit["disposition"] == "checked exact" and
                credit["type"] == prior["type"] and credit["declaration"] == prior["declaration"] and
                credit["profiles"] == prior["profiles"] == fixed["components"]["RCS"]["profiles"] and
                credit["run_id"] == prior["run_id"] == item["run_id"] == run and
                claims["source_commit"] == prior["source_commit"] == fixed["source_commit"] and
                sha(origin / "plan.json") == prior["plan_sha256"] and
                sha(origin / "Results" / artifact["path"]) == artifact["sha256"] ==
                credit["artifact_sha256"] == item["artifact_sha256"], "Unverified " + folder)
        for group, required in groups.items():
            for module in required:
                path = str((HERE.parent / group / (module + ".lean")).relative_to(QSC))
                if (i == 3 or (i == 2 and group != "Record") or (i == 1 and group == "Layout")
                        or path in prior["verified_inputs"]):
                    require(plan["files"][path] == prior["verified_inputs"][path], "Helper drift " + module)
    origin = HERE.parent / "Fresh"
    file = origin / "Results/evidence-review.json"
    require(sha(file) == reused["review_sha256"], "RCS-05 review drift")
    helpers = json.loads(file.read_bytes())
    artifact = helpers["artifact"]
    credit = claims["construction_objectives"][4]
    require(credit["id"] == helpers["objective"] == reused["id"] == "RCS-05" and
            helpers["class"] == "conditional" and credit["disposition"] == "checked conditional" and
            credit["run_id"] == helpers["run_id"] == reused["run_id"] and
            credit["type"] == helpers["type"] and credit["declaration"] == helpers["declaration"] and
            credit["profiles"] == helpers["profiles"] == fixed["components"]["RCS"]["profiles"] and
            claims["source_commit"] == helpers["source_commit"] == fixed["source_commit"] and
            sha(origin / "plan.json") == helpers["plan_sha256"] and
            sha(origin / "Results" / artifact["path"]) == artifact["sha256"] ==
            credit["artifact_sha256"] == reused["artifact_sha256"], "Unverified RCS-05 helper origin")
    for module in reused["modules"]:
        path = str((origin / (module + ".lean")).relative_to(QSC))
        require(module in helpers["modules"] and module not in ("Verify", "FreshExample", "FreshSecurity")
                and plan["files"][path] == helpers["verified_inputs"][path], "Helper drift " + module)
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
    imports = {"Std", *plan["imports"]}
    used = set()
    for module in modules:
        body = lean_files[module].read_text()
        require(all(m in imports for m in re.findall(r"^import\s+(\S+)", body, re.M)),
                "Unexpected import in " + module)
        used.update(re.findall(r"^import\s+(Mathlib\.\S+)", body, re.M))
        imports.add(module)
    require(sorted(used) == plan["imports"], "Imported Mathlib closure mismatch")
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
                          "prerequisites": prereq, "helper_evidence": reused,
                          "online_modules": modules, "prior_exports_retested": False,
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
        execute("lake", "exe", "cache", "get", *plan["imports"])
        execute("lake", "build", *plan["imports"])
    search = read("lake", "env", "printenv", "LEAN_PATH")
    paths = [str(Path(p).resolve()) for p in search.split(os.pathsep) if p]
    os.environ["LEAN_PATH"] = os.pathsep.join([str(BUILD)] + paths)
    require(sha(Path("lake-manifest.json")) == sha(OUT / "lake-manifest.json"), "Lake lock changed")
    actual = {p: read("git", "-C", Path(".lake/packages") / p, "rev-parse", "HEAD")
              for p in lock["dependencies"]}
    require(actual == lock["dependencies"], "Resolved revisions changed")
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
    result = {"campaign": "QSA-LEAN-03", "objective": plan["objective"], "declaration": EXPORT,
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
