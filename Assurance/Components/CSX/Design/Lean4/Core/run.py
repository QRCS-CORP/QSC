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

QSA-LEAN-04. Check CSX-01 in the pinned workspace. Reuse the shared qualification.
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
OUT = TEMP / "qsa-lean-04-core"
BUILD = TEMP / "core-build"
HERE = Path(__file__).resolve().parent
COMMON = QSC / "Assurance/Common/Toolchain/Lean4"
WORKFLOW = ".github/workflows/assurance-qsa-lean-04-core.yml"
EXPORT = "QRCS.CSX.coreInverse"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(*args):
    return subprocess.check_output(args, text=True).strip()


def record(name, data):
    (OUT / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def scalar_projection(qsc, lean):
    """Read the pinned straight-line scalar subset. Reject any unexpected statement."""
    import ast

    def check(ok, what):
        if not ok:
            raise ValueError("CSX-01 scalar correspondence failed for " + what)

    text = (qsc / "Source/QSC/csx.c").read_text()
    src = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    def strip(body):
        return re.sub(r"\s+", "", body)

    check("#ifdefined(QSC_CSX_EXTENDED_ROUND_COUNTS)#defineCSX_ROUND_COUNT40UL"
          "#else#defineCSX_ROUND_COUNT20UL#endif" in strip(src), "profile selection")
    rotate = src.split("static inline uint64_t csx_rotl64(", 1)[1].split("{", 1)[1].split("}", 1)[0]
    check(strip(rotate) == "return(value<<shift)|(value>>(64U-shift));", "shift and OR")
    body = src.split("static void csx_permute_p1024c(", 1)[1].split("{", 1)[1]
    init, rest = body.split("while (ctr != 0U)", 1)
    check(strip(init) == "".join(f"uint64_tX{i}=ctx->state[{i}U];" for i in range(16)) +
          "size_tctr=CSX_ROUND_COUNT;", "initial state")
    loop, stores = rest.split("{", 1)[1].split("}", 1)
    lines = [s.strip() for s in loop.splitlines() if s.strip()]
    check(len(lines) == 65 and strip(lines[-1]) == "ctr-=2;", "loop")
    ops = []
    for line in lines[:-1]:
        a = re.fullmatch(r"X(\d+) \+= X(\d+);", line)
        b = re.fullmatch(r"X(\d+) = csx_rotl64\(X\1 \^ X(\d+), (\d+)U\);", line)
        check(a or b, "assignment")
        ops.append((".add " if a else ".turn ") + " ".join((a or b).groups()))
    expected = "".join("qsc_intutils_le64to8(output" + (f"+{8*i}" if i else "") +
                       f",X{i}+ctx->state[{i}U]);" for i in range(16))
    check(strip(stores.split("}", 1)[0]) == expected, "feed-forward and offsets")
    utils = (qsc / "Source/QSC/intutils.c").read_text()
    store = strip(utils.split("void qsc_intutils_le64to8(", 1)[1].split("{", 1)[1].split("}", 1)[0])
    check(store == "QSC_ASSERT(output!=NULL);" + "".join(
        f"output[{i}U]=(uint8_t)" + (f"(value>>{8*i})" if i else "value") +
        "&0xFFU;" for i in range(8)), "little-endian stores")

    component = qsc / "Assurance/Components/CSX"
    ref = ast.parse((component / "References/reference.py").read_text())
    tuples = {n.targets[0].id: ast.literal_eval(n.value) for n in ref.body if isinstance(n, ast.Assign)
              and isinstance(n.targets[0], ast.Name) and n.targets[0].id in ("ROTATIONS", "GROUPS")}
    check(len(tuples["GROUPS"]) == len(tuples["ROTATIONS"]) == 8, "tuple count")
    model = []
    for (a,b,c,d), (u,v,w,z) in zip(tuples["GROUPS"], tuples["ROTATIONS"]):
        model.extend([f".add {a} {b}", f".turn {d} {a} {u}", f".add {c} {d}", f".turn {b} {c} {v}",
                      f".add {a} {b}", f".turn {d} {a} {w}", f".add {c} {d}", f".turn {b} {c} {z}"])
    check(ops == model, "reference tuples")
    schedule = lean["CsxSchedule"].read_text().split("def schedule : List Op :=", 1)[1]
    check(strip(schedule.split("]", 1)[0]) == strip("[" + ",".join(ops)), "Lean schedule")
    return ops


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
    row = fixed["components"]["CSX"]["objectives"][0]
    plan = json.loads((HERE / "plan.json").read_text())
    require(plan["standard"] == "QRCS-LEAN-1.0" and
            plan["campaign"] == fixed["components"]["CSX"]["phase"] == "QSA-LEAN-04" and
            plan["profiles"] == claims["profiles"], "Unexpected standard or campaign")
    require(plan["objective"] == row["id"] == "CSX-01" and
            plan["declaration"] == row["declaration"] == EXPORT, "Unexpected export")
    require(plan["imports"] == ["Std"] and plan["dependencies"] == [] and
            plan["source_blobs"] == source and row["class"] == "exact" and not row["requires"],
            "Unexpected CSX-01 model or source pins")
    require(plan["correspondence"] == correspondence and plan["assumptions"] == [] and
            plan["type_context"] == "open QRCS.CSX.Model", "Model correspondence mismatch")
    expected = ['CsxMix', 'CsxBytes', 'CsxScalar', 'CsxSchedule', 'CsxProfile', 'CsxOutput',
                 'CoreInverse', 'Verify']
    domain = (
        'Every 16-word state of 64-bit lanes in CSX-512/20 and CSX-512/40. Two-sided '
        'inversion applies to the scalar mixing core before feed-forward. The post-feed-'
        'forward output adds the original lanes modulo 2^64 and emits 16 little-endian words '
        'totaling 128 bytes.'
    )
    require(plan["modules"] == expected and plan["domain"] == domain,
            "Unexpected CSX-01 domain or module list")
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
    # Reuse the exact core definitions without compiling the previous preflight or its reports.
    support = (HERE.parent / "CSX.lean").read_text()
    core = support[support.index("abbrev Word"):support.index("def defaultName")].strip()
    require(core in lean_files["CsxMix"].read_text(), "Supporting core excerpt differs")
    scalar_ops = scalar_projection(QSC, lean_files)
    print("CSX-01 verified 16 scalar loads, 64 writes, 16 stores and reference tuples.")
    imports = {"Std"}
    for module in modules:
        body = lean_files[module].read_text()
        require(all(m in imports for m in re.findall(r"^import\s+(\S+)", body, re.M)),
                "Unexpected import in " + module)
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
                          "scalar_assignments": scalar_ops,
                          "core_modules": modules, "prior_exports_retested": False,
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
