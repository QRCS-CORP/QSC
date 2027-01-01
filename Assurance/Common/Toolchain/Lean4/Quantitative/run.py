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

QSA-LEAN-05. Check only the shared quantitative framework in the pinned workspace.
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
OUT = TEMP / "qsa-lean-05"
BUILD = TEMP / "framework-build"
HERE = Path(__file__).resolve().parent
COMMON = QSC / "Assurance/Common/Toolchain/Lean4"
WORKFLOW = ".github/workflows/assurance-qsa-lean-05.yml"
NAMES = ["primitiveSpec", "registered", "quantitative", "witnesses"]
IDS = ["QMAC-05", "SCB-05", "RCS-05", "RCS-06", "CSX-05", "CSX-06"]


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


def retained(plan, register):
    """Bind the existing evidence by identity without importing any old proof or control."""
    fixed = read_json(COMMON / "objectives.json")
    require(plan["source"] == register["source"] == fixed["source_commit"], "Wrong source")
    require(plan["baseline"] == register["baseline"], "Inconsistent baseline")
    review = read_json(COMMON / "Results/qualification-review.json")
    require(review["run_id"] == plan["qualification_run"] == 52838402273 and
            review["disposition"] == "qualified" and review["matched_controls"] == 7 and
            sha(COMMON / "Results" / review["artifact"]["path"]) == review["artifact"]["sha256"],
            "Missing qualification evidence")
    require(list(register["rows"]) == IDS, "Unexpected dependencies")
    originals = {}
    paths = {}
    for name, entry in register["rows"].items():
        component, part = name.split("-")
        root = QSC / "Assurance/Components" / component / "Design/Lean4"
        claims = read_json(root / "claims.json")
        row, = [r for r in claims["construction_objectives"] if r["id"] == name]
        prior = read_json(root / row["evidence"])
        artifact = prior["artifact"]
        require(row["disposition"] == "checked conditional" and
                claims["source_commit"] == prior["source_commit"] == plan["source"] and
                prior["objective"] == name and row["type"] == prior["type"] and
                entry["type_sha256"] == hashlib.sha256(row["type"].encode()).hexdigest(),
                "Claim drift " + name)
        for field in ("run_id", "job_id", "measured_commit", "declaration"):
            require(entry[field] == row[field] == prior[field], "Identity mismatch " + field)
        require(row["profiles"] == list(entry["profiles"].values()) and
                row["assumptions"] == entry["assumptions"] and
                row["quantitative_bound"] == entry["quantitative_bound"], "Model drift " + name)
        require(sha((root / row["model"]).with_name("plan.json")) == prior["plan_sha256"] and
                artifact["id"] == entry["artifact_id"] == row["artifact_id"] and
                sha((root / row["evidence"]).parent / artifact["path"]) ==
                artifact["sha256"] == row["artifact_sha256"] == entry["artifact_sha256"],
                "Retained evidence changed " + name)
        expected = {"QMAC": {"joint"}, "SCB": {"ideal", "bridge"},
                    "RCS": {"derive", "permutation"}, "CSX": {"derive", "stream"}}[component]
        if component in ("RCS", "CSX"):
            expected.add("fresh" if part == "05" else "online")
        require(set(entry["premises"]) == expected and entry["status"] ==
                {k: "ideal" if k == "ideal" else "open" for k in expected},
                "Undeclared or closed premise " + name)
        for path, blob in row["source_blobs"].items():
            if path not in paths:
                paths[path] = read("git", "-C", QSC, "hash-object", path)
            require(paths[path] == blob, "Source identity changed " + path)
        originals[name] = {"run_id": row["run_id"], "artifact_sha256": artifact["sha256"],
                           "type_sha256": entry["type_sha256"], "status": entry["status"]}
    return {"prior": originals, "source_blobs": paths, "qualification": review["run_id"]}


def inputs():
    """Verify the measured statement freeze, import order and per-file identities."""
    plan = read_json(HERE / "plan.json")
    register = read_json(HERE / "assumptions.json")
    require(plan["campaign"] == register["campaign"] == "QSA-LEAN-05", "Campaign mismatch")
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
    scope = retained(plan, register)
    scope["plan_sha256"] = sha(HERE / "plan.json")
    scope["register_sha256"] = sha(HERE / "assumptions.json")
    record("scope.json", scope)
    modules = ["SharedPrimitives", "AssumptionRegister", "QuantitativeBounds", "ScopeWitnesses", "Verify"]
    require(plan["modules"] == modules and len(plan["targets"]) == len(NAMES), "Wrong exports")
    require({p.stem for p in archive.glob("*.lean")} == set(modules), "Unexpected proof source")
    require(WORKFLOW in plan["files"] and sha(HERE / "run.py") == sha(archive / "run.py"),
            "Runner pin missing")
    BUILD.mkdir()
    permitted = set(plan["imports"])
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
        decl = "QRCS.Quantitative." + NAMES[i]
        prop = " ".join(target["type"].split())
        require(target["id"] == f"L05-0{i + 1}" and target["declaration"] == decl and
                target["module"] == modules[i] and
                verifier.count(f"example : {prop} := {decl} #print axioms {decl}") == 1,
                "Registered statement mismatch " + decl)
    shutil.copyfile(COMMON / "qualification.json", OUT / "qualification.json")
    print("Matched qualification and six conditional archives. Only QSA-LEAN-05 is scheduled.")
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
    """Elaborate each listed input once, then audit the exact exports and their dependencies."""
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
