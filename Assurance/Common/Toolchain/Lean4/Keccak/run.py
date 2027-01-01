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

QSA-LEAN-10. Check only the shared Keccak, sponge, SHA3 and SHAKE specifications in the pinned workspace.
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
OUT = TEMP / "qsa-lean-10"
BUILD = TEMP / "keccak-build"
HERE = Path(__file__).resolve().parent
COMMON = QSC / "Assurance/Common/Toolchain/Lean4"
WORKFLOW = ".github/workflows/assurance-qsa-lean-10.yml"
SHARED = COMMON / "Quantitative"
STATE = QSC / "Assurance/Components/SCB/Design/Lean4/State"
NAMES = ["layout","routing","permutation","squeezing","absorption","delimiters","profiles","hashes","xofs"]
OWNERS = ["KeccakLayout","KeccakRound","KeccakPermutation","KeccakSqueeze","KeccakAbsorb","KeccakAbsorb","KeccakModes","KeccakModes","KeccakModes"]
NEW = ["KeccakLayout","KeccakRound","KeccakPermutation","KeccakSqueeze","KeccakAbsorb","KeccakModes","Examples","Verify"]


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(*args):
    return subprocess.check_output(args, text=True).strip()


def record(name, data):
    (OUT / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def read_json(path):
    return json.loads(path.read_bytes())


def retained(plan):
    """Bind previous proof sources, registered games and original archives by digest."""
    qual = read_json(COMMON / "Results/qualification-review.json")
    shared = read_json(SHARED / "plan.json")
    framework = read_json(SHARED / "Results/evidence-review.json")
    require(qual["matched_controls"] == 7 and qual["disposition"] == "qualified" and
            qual["run_id"] == plan["qualification_run"] == 52838402273, "Qualification mismatch")
    require(framework["run_id"] == 53069440475 and framework["conclusion"] == "success" and
            framework["register_sha256"] == sha(SHARED / "assumptions.json") and
            all(x["type_checked"] for x in framework["targets"]) and
            [x["type"] for x in framework["targets"]] == [x["type"] for x in shared["targets"]],
            "Framework drift")
    state = read_json(STATE / "plan.json")
    evidence = read_json(STATE / "Results/evidence-review.json")
    require(state["objective"] == evidence["objective"] == "SCB-01" and
            state["type"] == evidence["type"] and evidence["run_id"] == 52881981250 and
            state["source_blobs"] == evidence["source_blobs"], "SCB-01 binding")
    prior = {"SCB-01": evidence["run_id"], "QSA-LEAN-05": framework["run_id"]}
    for root, review in [(COMMON, qual), (SHARED, framework), (STATE, evidence)]:
        archive = review["artifact"]
        require(sha(root / "Results" / archive["path"]) == archive["sha256"],
                "Missing original evidence " + archive["path"])
        if root != COMMON:
            require(sha(root / "plan.json") == review["plan_sha256"] and
                    review["source_commit"] == plan["source"], "Frozen statement drift")
    require(prior == plan["prerequisites"], "Unregistered prerequisite")
    modules = plan["dependencies"]
    require(modules == ["Octet", "SpongePad", "SpongeCore"], "Wrong imports")
    for module in modules:
        path = str((STATE / (module + ".lean")).relative_to(QSC))
        require(plan["files"][path] == state["files"][path] ==
                evidence["artifact"]["checked_member_sha256"]["inputs/" + module + ".lean"],
                "Changed dependency " + path)
    require(plan["source_blobs"] == {p: h for p, h in state["source_blobs"].items()
                                     if p in ("Source/QSC/sha3.c", "Source/QSC/sha3.h")}, "Source mismatch")
    for path, blob in plan["source_blobs"].items():
        require(read("git", "-C", QSC, "hash-object", path) == blob, "Source drift " + path)
    source = (QSC / "Source/QSC/sha3.c").read_text()
    rounds = (HERE / "KeccakRound.lean").read_text()
    rc = re.findall(r"0x[0-9a-fA-F]{16}", source.split("KECCAK_ROUND_CONSTANTS[", 1)[1])[:24]
    require(len(rc) == 24 and rc == re.findall(r"0x[0-9a-fA-F]{16}", rounds), "Round table drift")
    offsets = [0] * 25
    x, y = 1, 0
    for t in range(1, 25):
        offsets[x + 5 * y] = (t * (t + 1) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    tab = rounds.split("def offsets : List Nat :=", 1)[1].split("]", 1)[0]
    require(list(map(int, re.findall(r"\d+", tab))) == offsets, "Rotation table drift")
    return {"constants": rc, "offsets": offsets, "qualification": qual["run_id"], "prior": prior, "source_blobs": plan["source_blobs"],
            "dependencies": modules, "assumptions": plan["assumptions"]}


def inputs():
    """Verify the measured statement freeze, import order and per-file identities."""
    plan = read_json(HERE / "plan.json")
    require(plan["campaign"] == "QSA-LEAN-10", "Campaign mismatch")
    archive = OUT / "inputs"
    archive.mkdir()
    shutil.copyfile(HERE / "plan.json", archive / "plan.json")
    for group in ("files", "retained_inputs"):
        for path, digest in plan[group].items():
            src = (QSC / path).resolve()
            require(src.is_relative_to(QSC) and sha(src) == digest, "Input mismatch " + path)
            if group == "files":
                require(not (archive / src.name).exists(), "Duplicate input")
                shutil.copyfile(src, archive / src.name)
    scope = retained(plan)
    scope["plan_sha256"] = sha(HERE / "plan.json")
    scope["register_sha256"] = sha(SHARED / "assumptions.json")
    record("scope.json", scope)
    modules = plan["dependencies"] + NEW
    require(plan["modules"] == modules and len(plan["targets"]) == len(NAMES), "Wrong exports")
    require({p.stem for p in archive.glob("*.lean")} == set(modules), "Unexpected proof source")
    require(WORKFLOW in plan["files"] and sha(HERE / "run.py") == sha(archive / "run.py"),
            "Runner pin missing")
    BUILD.mkdir()
    permitted = set(plan["imports"]) | {"Std"}
    used = set()
    for name in modules:
        src = archive / (name + ".lean")
        body = src.read_text()
        require(not re.search(r"\b(sorry|admit|axiom|unsafe|extern|implemented_by|native_decide)\b", body),
                "Disallowed construct in " + name)
        imports = re.findall(r"^import\s+(\S+)", body, re.M)
        require(set(imports) <= permitted, "Unexpected imports in " + name)
        used.update(m for m in imports if m.startswith("Mathlib."))
        permitted.add(name)
        shutil.copyfile(src, BUILD / src.name)
    require(sorted(used) == plan["imports"], "Dependency mismatch")
    verifier = " ".join((BUILD / "Verify.lean").read_text().split())
    require(verifier.count("#print axioms ") == len(NAMES) == verifier.count("example : "),
            "Wrong number of checks")
    for i, target in enumerate(plan["targets"]):
        decl = "QRCS.Keccak." + NAMES[i]
        prop = " ".join(target["type"].split())
        require(target["id"] == f"L10-0{i + 1}" and target["declaration"] == decl and
                target["module"] == OWNERS[i] and
                verifier.count(f"example : {prop} := {decl} #print axioms {decl}") == 1,
                "Registered statement mismatch " + decl)
    shutil.copyfile(COMMON / "qualification.json", OUT / "qualification.json")
    print("Matched qualification, SCB-01 and the shared framework. Only QSA-LEAN-10 is scheduled.")
    return plan, read_json(OUT / "qualification.json")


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
        require(plan["imports"] == [], "Only Std and pinned local modules are in scope")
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
    """Elaborate each listed input once, then audit the exact exports and their dependencies."""
    entries = []
    for module in plan["modules"]:
        cmd = ["lean", "-DwarningAsError=true", "-o", module + ".olean", module + ".lean"]
        print(shlex.join(cmd))
        try:
            proc = subprocess.run(cmd, cwd=BUILD, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, timeout=120 if module == "Examples" else 300)
        except subprocess.TimeoutExpired as exc:
            proc = subprocess.CompletedProcess(cmd, 124, (exc.stdout or b"").decode() +
                                               "\nTimeout in " + module + "\n")
        log = proc.stdout
        print(log, end="")
        (OUT / (module + ".log")).write_text(log)
        entries.append({"module": module, "command": cmd, "exit": proc.returncode,
                        "sha256": sha(BUILD / (module + ".lean"))})
        record("commands.json", entries)
        require(proc.returncode == 0 and (BUILD / (module + ".olean")).is_file(), "Failed " + module)
        require(not re.search(r"\b(?:warning|error):", log), "Diagnostics from " + module)
        if module == "Examples":
            import witness
            checks = witness.check(log.splitlines())
            require(checks["count"] == 17 and checks["hashlib_count"] == 12, "Incomplete examples")
            record("witnesses.json", checks)
        elif module != "Verify":
            require(not log.strip(), "Unexpected output from " + module)
    reports = []
    remaining = " ".join(log.split())
    for target in plan["targets"]:
        decl = target["declaration"]
        pattern = "'" + re.escape(decl) + r"' (?:depends on axioms: \[([^\]]+)\]|does not depend on any axioms)"
        match = re.match(pattern, remaining)
        require(match, "Missing audit " + decl)
        axioms = [s.strip() for s in match[1].split(",")] if match[1] else []
        require(len(axioms) == len(set(axioms)) and set(axioms) <= set(lock["allowed_axioms"]),
                "Unapproved dependencies " + repr(axioms))
        remaining = remaining[match.end():].strip()
        reports.append({"id": target["id"], "declaration": decl, "type_checked": True,
                        "type_sha256": hashlib.sha256(target["type"].encode()).hexdigest(),
                        "axioms": sorted(axioms)})
    require(not remaining, "Unregistered audit output " + remaining)
    result = {"campaign": plan["campaign"], "head": os.environ["GITHUB_SHA"],
              "witnesses_sha256": sha(OUT / "witnesses.json"),
              "exports": reports, "shared_controls_executed": 0, "prior_exports_executed": 0,
              "modules": plan["modules"], "plan_sha256": sha(HERE / "plan.json")}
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
