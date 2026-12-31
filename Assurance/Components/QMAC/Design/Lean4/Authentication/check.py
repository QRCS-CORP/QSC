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

QSA-LEAN-01. Check QMAC-05 using the registered QMAC-01 through QMAC-04 dependencies.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil

QSC = Path(os.environ["GITHUB_WORKSPACE"]) / "qsc"
HERE = Path(__file__).resolve().parent
FIELD = HERE.parent / "Field"
FRAMING = HERE.parent / "Framing"
STREAMING = HERE.parent / "Streaming"
DIFFERENCE = HERE.parent / "Difference"
COMMON = QSC / "Assurance/Common/Toolchain/Lean4"
WORKFLOW = ".github/workflows/assurance-qsa-lean-01-authentication.yml"
EXPORT = "QRCS.QMAC.forgeryBound"
DEPS = ["Arith", "Octets", "Address", "Bits", "Convolution", "Criterion", "Reduction", "FieldProof"]
FRAME_DEPS = ["FrameBytes", "BlockPoly", "Framing"]
STREAM_DEPS = ["StreamSplit", "StreamHorner", "StreamState", "StreamFinal"]
DIFF_DEPS = ["DifferencePoly", "UniformRoots", "Difference"]
NEW = ["AuthCount", "AuthMass", "AuthExchange", "AuthPoint", "AuthGame", "AuthBranch",
       "AuthIdeal", "AuthOracle", "AuthReduction", "AuthenticationModel", "Verify"]


def require(ok, reason):
    if not ok:
        raise SystemExit(reason)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def load_driver():
    """Reuse the pinned installer and Lean checker without invoking the field entry point."""
    helper = FIELD / "run.py"
    require(digest(helper) == "b3b14946608b3c43dcd3dc46368039e6d206dfd7ae7601cebf65b52987090171",
            "Unexpected driver revision")
    spec = importlib.util.spec_from_file_location("qmac_lean_driver", helper)
    driver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(driver)
    driver.OUT = driver.TEMP / "qsa-lean-01-authentication"
    driver.BUILD = driver.TEMP / "authentication-build"
    driver.EXPORT = EXPORT
    return driver


def inputs(driver):
    """Resolve all four retained proofs and stage only the declared sources."""
    fixed = {
        COMMON / "objectives.json": "3edbfd4ace076dfbf402995621bdaaec4452b2bf6cb6d34dfc2e6bc0ac8b28d2",
        COMMON / "qualification.json": "7742bd6bdb28e76c450d7254f813a5c48600d2966721b3e1e0d5c0b343146305",
        COMMON / "Results/qualification-review.json": "02f604142e3f4cb23a80e094ad2aa3bd4a5e96c040c129996ad4ad10ac2271b6",
        FIELD / "Results/evidence-review.json": "b3aa80b78eb4572c285e24aca12012db888a21db70c32363de53e5e14f6703cb",
        FRAMING / "Results/evidence-review.json": "f0ebad5e06d357fc7944dbf8a399915716d66d002a33064272229f12e9c3e664",
        STREAMING / "Results/evidence-review.json": "5c106dd9470de37623a3749588a82a7e9d85b73389541aaf2a0c71460445098a",
        DIFFERENCE / "Results/evidence-review.json": "ac726951fbccbd407332285f2d5ddb4f194b014ba52bec5dea2e02eec543ee32",
    }
    for file, expected in fixed.items():
        require(digest(file) == expected, "Unexpected revision of " + str(file))
    register = load(COMMON / "objectives.json")
    require(digest(COMMON / "inventory.json") == register["inventory_sha256"], "Inventory drift")
    source = load(COMMON / "inventory.json")["components"]["QMAC"]["source_blobs"]
    for name, blob in source.items():
        require(driver.read("git", "-C", QSC, "rev-parse", "HEAD:" + name) == blob, "Source drift")
    row = register["components"]["QMAC"]["objectives"][4]
    plan = load(HERE / "plan.json")
    claims = load(HERE.parent / "claims.json")["construction_objectives"]
    require(row["id"] == plan["objective"] == "QMAC-05" and
            row["class"] == "conditional" and row["requires"] == ["QMAC-03", "QMAC-04"] and
            row["declaration"] == plan["declaration"] == EXPORT, "Unexpected authentication objective")
    reviewed = {}
    for folder, claim, expected, run in [
            (FIELD, claims[0], "QMAC-01", 52841814861),
            (FRAMING, claims[1], "QMAC-02", 52843622589),
            (STREAMING, claims[2], "QMAC-03", 52854685412),
            (DIFFERENCE, claims[3], "QMAC-04", 52856627988)]:
        prior = load(folder / "Results/evidence-review.json")
        artifact = prior["artifact"]
        require(claim["id"] == prior["objective"] == expected and claim["disposition"] == "checked exact"
                and prior["run_id"] == plan[folder.name.lower() + "_run"] == run
                and prior["imports"] == plan["imports"]
                and digest(folder / "plan.json") == prior["plan_sha256"]
                and digest(folder / "Results" / artifact["path"]) == artifact["sha256"]
                and claim["artifact_sha256"] == artifact["sha256"], "Dependency mismatch " + expected)
        reviewed[folder] = prior
    require(plan["modules"] == DEPS + FRAME_DEPS + STREAM_DEPS + DIFF_DEPS + NEW and
            plan["dependencies"] == DEPS + FRAME_DEPS + STREAM_DEPS + DIFF_DEPS, "Unexpected module closure")
    archive = driver.OUT / "inputs"
    archive.mkdir()
    driver.BUILD.mkdir()
    shutil.copyfile(HERE / "plan.json", archive / "plan.json")
    shutil.copyfile(COMMON / "qualification.json", driver.OUT / "qualification.json")
    files = [QSC / WORKFLOW, HERE / "check.py", FIELD / "run.py"]
    files += [FIELD / (m + ".lean") for m in DEPS]
    files += [FRAMING / (m + ".lean") for m in FRAME_DEPS]
    files += [STREAMING / (m + ".lean") for m in STREAM_DEPS]
    files += [DIFFERENCE / (m + ".lean") for m in DIFF_DEPS] + [HERE / (m + ".lean") for m in NEW]
    require({str(p.relative_to(QSC)) for p in files} == set(plan["files"]), "Unregistered inputs")
    for file in files:
        path = str(file.relative_to(QSC))
        require(digest(file) == plan["files"][path], "Input mismatch " + path)
        if file.parent in reviewed:
            require(digest(file) == reviewed[file.parent]["verified_inputs"][path], "Dependency drift " + path)
        shutil.copyfile(file, archive / file.name)
        if file.suffix == ".lean":
            shutil.copyfile(file, driver.BUILD / file.name)
    verifier = " ".join((driver.BUILD / "Verify.lean").read_text().split())
    prop = " ".join(plan["type"].split())
    require(prop and f"example : {prop} := {EXPORT}" in verifier and
            verifier.count("#print axioms " + EXPORT) == 1, "Missing type or axiom check")
    driver.record("scope.json", {"source": register["source_commit"], "source_blobs": source,
                  "objective": row, "qualification_run": 52838402273,
                  "plan_sha256": digest(HERE / "plan.json"), "field_run": reviewed[FIELD]["run_id"],
                  "field_artifact_sha256": reviewed[FIELD]["artifact"]["sha256"],
                  "framing_run": reviewed[FRAMING]["run_id"],
                  "framing_artifact_sha256": reviewed[FRAMING]["artifact"]["sha256"],
                  "field_dependencies": DEPS, "framing_dependencies": FRAME_DEPS,
                  "streaming_run": reviewed[STREAMING]["run_id"],
                  "streaming_artifact_sha256": reviewed[STREAMING]["artifact"]["sha256"],
                  "streaming_dependencies": STREAM_DEPS,
                  "difference_run": reviewed[DIFFERENCE]["run_id"],
                  "difference_artifact_sha256": reviewed[DIFFERENCE]["artifact"]["sha256"],
                  "difference_dependencies": DIFF_DEPS,
                  "authentication_modules": NEW, "prior_exports_retested": False})
    return plan, load(COMMON / "qualification.json")


if __name__ == "__main__":
    engine = load_driver()
    engine.OUT.mkdir()
    try:
        manifest, qualification = inputs(engine)
        engine.prepare(manifest, qualification)
        engine.prove(manifest, qualification)
    finally:
        paths = sorted(p for p in engine.OUT.rglob("*") if p.is_file())
        (engine.OUT / "SHA256SUMS").write_text("".join(
            digest(p) + "  " + str(p.relative_to(engine.OUT)) + "\n" for p in paths))
