"""Validate the QSA-LEAN-00 hosted controls in the pinned VCVio workspace."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
OUT = Path(sys.argv[1]).resolve()
PLAN = json.loads((ROOT / "qualification.json").read_text())
ALLOWED = set(PLAN["allowed_axioms"])


def read(*args):
    return subprocess.check_output(args, text=True).strip()


def require(condition, explanation):
    if not condition:
        raise SystemExit(explanation)


def write(name, data):
    (OUT / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def inspect_axioms(log, name):
    """Fail closed on missing, duplicate or nonstandard Lean reports."""
    prefix = r"^\s*['`]?" + re.escape(name) + r"['`]?\s+"
    reports = re.findall(prefix + r"(does not depend on any axioms|depends on axioms:\s*\[[^\]]*\])", log, re.M)
    if len(reports) != 1:
        raise ValueError(f"expected one axiom report for {name}, got {len(reports)}")
    msg = reports[0]
    if msg.startswith("does not"):
        return set()
    names = {x.strip() for x in msg.split("[", 1)[1][:-1].split(",")}
    if not all(re.fullmatch(r"[A-Za-z0-9_'.]+", x) for x in names):
        raise ValueError(f"malformed axiom report for {name}")
    return names


def lean(fixture):
    path = ROOT / "Controls" / (fixture + ".lean")
    proc = subprocess.run(["lake", "env", "lean", str(path)], text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
    (OUT / (fixture + ".log")).write_text(proc.stdout)
    print(f"{fixture} returned {proc.returncode}\n{proc.stdout}", flush=True)
    return proc.returncode, proc.stdout


def main():
    require(platform.machine() == PLAN["architecture"], "Unexpected host")
    rev = read("git", "rev-parse", "HEAD")
    require(rev == PLAN["vcvio"]["commit"], "VCVio mismatch")
    dependencies = {}
    for package, expected in PLAN["dependencies"].items():
        path = Path(".lake/packages") / package
        actual = read("git", "-C", str(path), "rev-parse", "HEAD")
        require(actual == expected, "Revision mismatch in " + package)
        dependencies[package] = actual
    version = read("lean", "--version")
    require("version " + PLAN["lean"]["version"] in version, version)
    write("environment.json", {
        "lean": version, "lake": read("lake", "--version"), "vcvio": rev,
        "dependencies": dependencies, "host": platform.platform(),
        "runner": {k: os.environ.get(k) for k in [
            "GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
            "GITHUB_REF", "RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion"]},
        "python": sys.version,
    })
    shutil.copytree(ROOT / "Controls", OUT / "Controls")
    shutil.copy2(ROOT / "qualify.py", OUT)
    shutil.copy2(ROOT / "prepare.sh", OUT)
    observed = {}
    code, good = lean("Positive")
    require(code == 0 and not re.search(r"\b(?:error|warning):", good), "Positive control diagnostics")
    for cid, name in PLAN["positive"].items():
        axioms = inspect_axioms(good, name)
        require(axioms <= ALLOWED, f"Unexpected dependencies of {name}: {axioms}")
        observed[cid] = {"accepted": name, "axioms": sorted(axioms)}
    code, invalid = lean("Invalid")
    require(code == 1 and "error:" in invalid and "rfl" in invalid and "Invalid.lean:" in invalid,
            "Wrong or missing equality diagnostic")
    observed["L00-04"] = {"rejected": "incorrect equality", "exit": code}
    for cid, fixture, name, expected in [
        ("L00-05", "Incomplete", "qsaIncomplete", "sorryAx"),
        ("L00-06", "Foreign", "qsaDependent", "qsaForeign")
    ]:
        code, log = lean(fixture)
        require(code == 0, "The axiom probe did not elaborate")
        rejected = inspect_axioms(log, name) - ALLOWED
        require(rejected == {expected}, "Wrong rejected axiom set: " + str(rejected))
        observed[cid] = {"rejected": name, "forbidden": sorted(rejected)}
    try:
        inspect_axioms(good, "qsaMissing")
    except ValueError as exc:
        require(str(exc).endswith("got 0"), str(exc))
        observed["L00-07"] = {"rejected": str(exc)}
    else:
        raise SystemExit("Missing theorem was accepted")
    require(set(observed) == set(PLAN["positive"]) | set(PLAN["negative"]), "Control count mismatch")
    result = {"campaign": PLAN["campaign"], "head": os.environ["GITHUB_SHA"],
              "controls": observed, "passed": len(observed), "component_proofs": 0}
    write("results.json", result)
    print(json.dumps(result, indent=2))
    paths = sorted(f for f in OUT.rglob("*") if f.is_file() and f.name != "SHA256SUMS")
    (OUT / "SHA256SUMS").write_text("".join(
        hashlib.sha256(f.read_bytes()).hexdigest() + "  " + str(f.relative_to(OUT)) + "\n"
        for f in paths))


if __name__ == "__main__":
    main()
