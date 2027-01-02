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

QSA-LEAN-16. Check the new CSX shared-function security statements.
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

QSC = (Path(os.environ["GITHUB_WORKSPACE"]) / "qsc").resolve()
TEMP = Path(os.environ["RUNNER_TEMP"])
OUT = TEMP / "qsa-lean-16"
BUILD = TEMP / "csx-security-build"
HERE = Path(__file__).resolve().parent
COMMON = QSC / "Assurance/Common/Toolchain/Lean4"
WORKFLOW = ".github/workflows/assurance-qsa-lean-16.yml"
COMPONENTS = ("CSX",)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(*args):
    return subprocess.check_output(args, text=True).strip()


def record(name, data):
    tmp = OUT / (name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    tmp.replace(OUT / name)


def read_json(path):
    return json.loads(path.read_bytes())


def checked_path(path):
    """Require a canonical repository-relative path before reading an input."""
    src = (QSC / path).resolve()
    require(src.is_relative_to(QSC) and str(src.relative_to(QSC)) == path and src.is_file(),
            "Invalid input " + path)
    return src


def retained(plan):
    """Validate the earlier evidence and C source identities without rerunning the controls."""
    for path, digest in plan["retained_inputs"].items():
        require(sha(checked_path(path)) == digest, "Retained input drift " + path)
    qual = read_json(COMMON / "Results/qualification-review.json")
    require(qual["matched_controls"] == 7 and qual["disposition"] == "qualified" and
            qual["run_id"] == plan["qualification_run"] == 52838402273, "Qualification mismatch")
    require(plan["source_blobs"], "No registered source blobs")
    for path, blob in plan["source_blobs"].items():
        require(read("git", "-C", QSC, "hash-object", "--no-filters", checked_path(path)) == blob,
                "Source drift " + path)
    shutil.copyfile(COMMON / "qualification.json", OUT / "qualification.json")
    record("scope.json", {"qualification": qual["run_id"], "source": plan["source"],
           "baseline": plan["baseline"], "source_blobs": plan["source_blobs"],
           "revision": plan["revision"], "plan_sha256": sha(HERE / "plan.json"),
           "retained_inputs": plan["retained_inputs"], "groups": plan["groups"]})
    return read_json(OUT / "qualification.json")


def check_verifiers(group, paths, targets):
    """Bind one independent verifier and one dependency report to each active type."""
    require(targets and [Path(p).stem for p in paths[-len(targets):]] ==
            [t["verifier"] for t in targets], "Verifier order mismatch " + group)
    owners = {Path(p).stem for p in paths[:-len(targets)] if (QSC / p).parent == HERE}
    require(not any(m.startswith("Verify") for m in owners), "Extra verifier")
    for target in targets:
        module = target["verifier"]
        body = " ".join((BUILD / group / (module + ".lean")).read_text().split())
        require(body.count("#print axioms ") == 1 == body.count("example : "),
                "Wrong number of checks " + module)
        decl = target["declaration"]
        prop = " ".join(target["type"].split())
        statement = f"example : {prop} := {decl} #print axioms {decl}"
        require(target["module"] in owners and body.count(statement) == 1,
                "Registered statement mismatch " + decl)


def inputs():
    """Check file hashes and derive each group's imports in the specified build order."""
    plan = read_json(HERE / "plan.json")
    require(plan["campaign"] == "QSA-LEAN-16" and HERE == COMMON / "CsxSecurity", "Campaign mismatch")
    groups = plan["groups"]
    active = [group for group in COMPONENTS if group in groups]
    require(active and set(groups) == {"Common", *active}, "Invalid group selection")
    paths = [path for group in groups.values() for path in group]
    require(len(paths) == len(set(paths)) and all(path.endswith(".lean") for path in paths),
            "Invalid Lean inputs")
    require(set(paths) == {p for p in plan["files"] if p.endswith(".lean")} and
            {WORKFLOW, str((HERE / "run.py").relative_to(QSC))} <= set(plan["files"]),
            "Unmeasured build inputs")
    archive = OUT / "inputs"
    archive.mkdir()
    shutil.copyfile(HERE / "plan.json", archive / "plan.json")
    for path, digest in plan["files"].items():
        src = checked_path(path)
        require(sha(src) == digest, "Input mismatch " + path)
        if src.parent == HERE or path == WORKFLOW:
            require(not (archive / src.name).exists(), "Duplicate archived input " + path)
            shutil.copyfile(src, archive / src.name)
    lock = retained(plan)
    targets = plan["targets"]
    require({t["component"] for t in targets} == set(active) and
            len(targets) == len({t["id"] for t in targets}) == len({t["declaration"] for t in targets})
            == len({t["verifier"] for t in targets}),
            "Invalid target registry")
    require(plan["active"] == [t["id"] for t in targets if t["id"] not in plan["reused"]] and
            set(plan["reused"]) <= {t["id"] for t in targets}, "Invalid active selection")
    targets = [t for t in targets if t["id"] in plan["active"]]
    BUILD.mkdir()
    common = set()
    mathlib = set()
    for group in ["Common", *active]:
        require(groups[group], "Empty group " + group)
        permitted = common | {"Std"}
        (BUILD / group).mkdir()
        (OUT / "logs" / group).mkdir(parents=True)
        for path in groups[group]:
            src = QSC / path
            name = src.stem
            require(name not in permitted and not name.endswith(("Example", "Examples")) and
                    (not name.startswith("Verify") or
                     (group != "Common" and src.parent == HERE and
                      name in {t["verifier"] for t in targets})),
                    "Duplicate or excluded module " + path)
            body = src.read_text()
            require(not re.search(r"\b(sorry|admit|axiom|unsafe|extern|implemented_by|native_decide)\b", body),
                    "Disallowed construct in " + path)
            for dep in re.findall(r"^import[ \t]+(\S+)", body, re.M):
                if dep.startswith("Mathlib."):
                    mathlib.add(dep)
                else:
                    require(dep in permitted, "Unresolved import " + dep + " in " + path)
            permitted.add(name)
            shutil.copyfile(src, BUILD / group / src.name)
        if group == "Common":
            common = permitted
        else:
            check_verifiers(group, groups[group], [t for t in targets if t["component"] == group])
    require(sorted(mathlib) == plan["imports"], "Mathlib closure mismatch")
    print("Matched qualification and retained inputs. Only QSA-LEAN-16 verifiers are scheduled.")
    return plan, lock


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
        if plan["imports"]:
            execute("lake", "exe", "cache", "get", *plan["imports"])
            execute("lake", "build", *plan["imports"])
    search = read("lake", "env", "printenv", "LEAN_PATH")
    paths = [str(Path(p).resolve()) for p in search.split(os.pathsep) if p]
    search_paths = {}
    for group in plan["groups"]:
        local = [str(BUILD / group)]
        if group != "Common":
            local.append(str(BUILD / "Common"))
        search_paths[group] = os.pathsep.join(local + paths)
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
           "lean_path": search_paths, "lean_sha256": release["sha256"]})
    return search_paths


def audit(log, targets, lock):
    """Require one complete, ordered dependency report per locally checked statement."""
    remaining = " ".join(log.split())
    reports = []
    for target in targets:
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
    return reports


def prove(plan, lock, search_paths):
    """Build only the frozen dependency closure and check the new exports once."""
    groups = plan["groups"]
    active = [group for group in COMPONENTS if group in groups]
    entries = []

    def compile_module(group, path, verifier=False):
        src = BUILD / group / Path(path).name
        module = src.stem
        digest = sha(src)
        require(digest == plan["files"][path], "Build input drift " + path)
        cmd = ["lean", "-DwarningAsError=true", "-o", module + ".olean", src.name]
        env = dict(os.environ, LEAN_PATH=search_paths[group])
        print(group, shlex.join(cmd))
        try:
            proc = subprocess.run(cmd, cwd=src.parent, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, timeout=300)
            log, code = proc.stdout, proc.returncode
        except subprocess.TimeoutExpired as exc:
            log = (exc.stdout or b"").decode(errors="replace") + "\nTimeout in " + path + "\n"
            code = 124
        except OSError as exc:
            log, code = str(exc) + "\n", 127
        (OUT / "logs" / group / (module + ".log")).write_text(log)
        if log:
            print(group, module, log)
        entries.append({"group": group, "path": path, "module": module,
                        "command": cmd, "exit": code, "sha256": digest})
        record("commands.json", entries)
        require(code == 0 and src.with_suffix(".olean").is_file(), "Failed " + path)
        require(not re.search(r"\b(?:warning|error):", log), "Diagnostics from " + path)
        require(verifier or not log.strip(), "Unexpected output from " + path)
        return log

    for path in groups["Common"]:
        compile_module("Common", path)
    targets = [t for t in plan["targets"] if t["id"] in plan["active"]]
    failures = []
    for group in active:
        for path in groups[group][:-len(targets)]:
            # Collect independent source diagnostics in this build. No
            # export gets checked until every new model compiles cleanly.
            try:
                compile_module(group, path)
            except RuntimeError as error:
                failures.append(str(error))
    require(not failures, "Model compilation failed: " + ", ".join(failures))

    reports = []
    for target in targets:
        group = target["component"]
        path = str((HERE / (target["verifier"] + ".lean")).relative_to(QSC))
        log = compile_module(group, path, verifier=True)
        reports.extend(audit(log, [target], lock))
        record("partial.json", reports)
    result = {"campaign": plan["campaign"], "head": os.environ["GITHUB_SHA"],
              "exports": reports,
              "shared_controls_executed": 0, "prior_exports_executed": 0,
              "groups": groups, "plan_sha256": sha(HERE / "plan.json")}
    record("results.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    OUT.mkdir()
    try:
        manifest, qualification = inputs()
        paths = prepare(manifest, qualification)
        prove(manifest, qualification, paths)
    finally:
        files = sorted(p for p in OUT.rglob("*") if p.is_file())
        (OUT / "SHA256SUMS").write_text("".join(
            sha(p) + "  " + str(p.relative_to(OUT)) + "\n" for p in files))
