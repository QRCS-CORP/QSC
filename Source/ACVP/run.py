#!/usr/bin/env python3
# 2020-2026 Quantum Resistant Cryptographic Solutions Corporation
# All Rights Reserved.
#  *
# NOTICE:
# This software and all accompanying materials are the exclusive property of
# Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
# and technical concepts contained herein are proprietary to QRCS and are
# protected under applicable Canadian, U.S., and international copyright,
# patent, and trade secret laws.
#  *
# CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
# - This software includes implementations of cryptographic primitives and
#   algorithms that are standardized or in the public domain, such as AES
#   and SHA-3, which are not proprietary to QRCS.
# - This software also includes cryptographic primitives, constructions, and
#   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
#   related components, which are proprietary to QRCS.
# - All source code, implementations, protocol compositions, optimizations,
#   parameter selections, and engineering work contained in this software are
#   original works of QRCS and are protected under this license.
#  *
# LICENSE AND USE RESTRICTIONS:
# - This software is licensed under the Quantum Resistant Cryptographic Solutions
#   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
# - Permission is granted solely for non-commercial evaluation, academic research,
#   cryptographic analysis, interoperability testing, and feasibility assessment.
# - Commercial use, production deployment, commercial redistribution, or
#   integration into products or services is strictly prohibited without a
#   separate written license agreement executed with QRCS.
# - Licensing and authorized distribution are solely at the discretion of QRCS.
#  *
# EXPERIMENTAL CRYPTOGRAPHY NOTICE:
# Portions of this software may include experimental, novel, or evolving
# cryptographic designs. Use of this software is entirely at the user's risk.
#  *
# DISCLAIMER:
# THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
# FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
# LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
# ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
#  *
# FULL LICENSE:
# This software is subject to the Quantum Resistant Cryptographic Solutions
# Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
# are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
#  *
# Written by: John G. Underhill
# Contact: contact@qrcscorp.ca
#

"""Execute QSC's existing CAVP harness, preserving negative results.

This is an offline evidence runner, not an ACVTS Demo client or certificate.
The CAVP application reports failures in its output but does not return a
meaningful exit status; this wrapper checks every named suite and test result.
"""

import argparse
import datetime as dt
import hashlib
import html
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SUITES = (
    ("AES", r"Running the NIST CAVP AES tests", 8),
    ("SHA-2 and HMAC", r"Running the NIST CAVP SHA2 tests", 3),
    ("SHA-3 and SHAKE", r"Running the NIST CAVP SHA3 tests", 4),
    ("ML-KEM legacy interface", r"Running the NIST ACVP ML-KEM tests", 2),
    ("ML-DSA signature interfaces", r"Running the NIST (?:ACVP|CAVP) ML-DSA tests", 8),
    ("SLH-DSA signature interfaces", r"Running the NIST CAVP SLH-DSA tests", 12),
)
# The expected success messages are read from the repository's CAVP runner
# sources (cavp_aes.c, cavp_sha2.c, cavp_sha3.c, cavp_kyber.c,
# cavp_dilithium.c, cavp_sphincsplus.c). Each must appear exactly once and
# in source invocation order; an unrelated success line is never a substitute.
EXPECTED_SUCCESSES = (
    (
        "Success! Passed the CAVP CBC(AES-128) and CBC(AES-256) KAT tests.",
        "Success! Passed the CAVP ECB(AES-128) and ECB(AES-256) KAT tests.",
        "Success! Passed the CAVP CBC(AES-128) and CBC(AES-256) Monte Carlo tests.",
        "Success! Passed the CAVP ECB(AES-128) and ECB(AES-256) Monte Carlo tests.",
        "Success! Passed the CAVP CBC(AES-128) and CBC(AES-256) Multi-block Message tests.",
        "Success! Passed the CAVP ECB(AES-128) and ECB(AES-256) Multi-block Message tests.",
        "Success! Passed the CAVP CTR(AES-128) and CTR(AES-256) KAT tests.",
        "Success! Passed the CAVP GCM(AES-256) KAT tests.",
    ),
    (
        "Success! Passed the CAVP SHA256, SHA384, and SHA512 Long and Short Message KAT tests.",
        "Success! Passed the CAVP SHA256, SHA384, and SHA512 Monte Carlo KAT tests.",
        "Success! Passed the CAVP HMAC(SHA256) and HMAC(SHA512) KAT tests.",
    ),
    (
        "Success! Passed the CAVP SHA3-256, and SHA3-512 Long and Short Message KAT tests.",
        "Success! Passed the CAVP SHA3-256 and SHA3-512 Monte Carlo KAT tests.",
        "Success! Passed the CAVP SHAKE-128, and SHAKE-256 Long and Short Message KAT tests.",
        "Success! Passed the CAVP SHAKE-128, and SHAKE-256 and Monte Carlo KAT tests.",
    ),
    (
        "Success! Passed the ACVP key generation KAT tests.",
        "Success! Passed the ACVP encapsulation KAT tests.",
    ),
    (
        "Success! Passed the ML-DSA ACVP key generation KAT tests.",
        "Success! Passed the ML-DSA ACVP signature generation KAT tests.",
        "Success! Passed the ML-DSA-44 independent key generation KAT tests.",
        "Success! Passed the ML-DSA-44 independent signature generation and verification KAT tests.",
        "Success! Passed the ML-DSA-65 independent key generation KAT tests.",
        "Success! Passed the ML-DSA-65 independent signature generation and verification KAT tests.",
        "Success! Passed the ML-DSA-87 independent key generation KAT tests.",
        "Success! Passed the ML-DSA-87 independent signature generation and verification KAT tests.",
    ),
    (
        "Success! Passed the SLH-DSA ACVP key generation KAT tests.",
        "Success! Passed the SLH-DSA ACVP signature generation KAT tests.",
        "Success! Passed the SLH-DSA-SHAKE-128s independent key generation KAT tests.",
        "Success! Passed the SLH-DSA-SHAKE-128s independent signature generation and verification KAT tests.",
        "Success! Passed the SLH-DSA-SHAKE-192s independent key generation KAT tests.",
        "Success! Passed the SLH-DSA-SHAKE-192s independent signature generation and verification KAT tests.",
        "Success! Passed the SLH-DSA-SHAKE-256s independent key generation KAT tests.",
        "Success! Passed the SLH-DSA-SHAKE-256s independent signature generation and verification KAT tests.",
        "Success! Passed the SLH-DSA-SHAKE-128f independent self-consistency tests.",
        "Success! Passed the SLH-DSA-SHAKE-192f independent self-consistency tests.",
        "Success! Passed the SLH-DSA-SHAKE-256f independent self-consistency tests.",
        "Success! Passed the QRCS-SHAKE-512s independent self-consistency tests.",
    ),
)
# These are not silently promoted into ACVP passes.
UNIMPLEMENTED = (
    "Full ECC ACVP server verdicts; selected ECDSA/EDDSA/XECDH/KAS adapters are offline-tested",
    "NIST ACVP live verdicts for dedicated ML-KEM/ML-DSA/SLH-DSA APIs (offline vector adapters run separately)",
    "KMAC/cSHAKE full ACVP coverage (offline AFT only); HKDF SP800-56C KDA (RFC 5869 primitive checks only); PBKDF full NIST server verdict",
    "additional AES variable-tag and nonbyte-aligned configurations",
)
SUCCESS = re.compile(r"^Success! Passed ", re.IGNORECASE)
FAILURE = re.compile(
    r"(?:\bFAIL(?:ED|URE)?\b|\bERROR\s*:|\bFATAL\s*:|\bAssertionError\b|"
    r"\bTraceback\b|\bsegmentation fault\b|\baborted\b)", re.IGNORECASE)
SKIPPED = re.compile(
    r"^(?:SKIP(?:PED)?|NOT[ _-]+RUN|PENDING(?:[ _-]+SOURCE[ _-]+UPDATE)?)\s*(?:[:!]|$)|"
    r"\bskipped\s*=\s*[1-9][0-9]*\b", re.IGNORECASE)
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def default_output() -> Path:
    """Choose an approved transient output directory, never the source tree."""
    root = os.environ.get("RUNNER_TEMP") or os.environ.get("TEMP")
    if not root:
        if os.name == "nt":
            root = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
        else:
            root = "/var/tmp/" + os.environ.get("USER", "qsc")
    return Path(root) / "qsc-acvp" / "offline"


def classify(log: str) -> list[dict]:
    """Require exactly the CAVP source's 37 ordered passes and no negatives."""
    records = []
    lines = [ANSI.sub("", line).strip() for line in log.splitlines()]
    matches = []
    for name, expression, minimum in SUITES:
        locations = [i for i, line in enumerate(lines) if re.search(expression, line)]
        matches.append((name, minimum, locations))

    complete_order = (all(len(item[2]) == 1 for item in matches)
                      and [item[2][0] for item in matches] ==
                      sorted(item[2][0] for item in matches))
    for index, (name, minimum, locations) in enumerate(matches):
        if len(locations) != 1:
            records.append({"name": name, "status": "FAIL", "success_markers": 0,
                            "diagnostics": [f"Expected exactly one suite header; found {len(locations)}"]})
            continue

        start = locations[0]
        next_headers = [location for _, _, positions in matches
                        for location in positions if location > start]
        end = min(next_headers) if next_headers else len(lines)
        segment = lines[start + 1:end]
        expected = EXPECTED_SUCCESSES[index]
        failures = [line for line in segment if FAILURE.search(line) or SKIPPED.search(line)]
        observed = [line for line in segment if SUCCESS.match(line)]
        if len(expected) != minimum:
            failures.append("Internal error: expected marker count is inconsistent")
        if len(observed) != minimum:
            failures.append(f"Found {len(observed)} Success markers; expected exactly {minimum}")
        if observed != list(expected):
            failures.append("Missing, repeated, unexpected or out-of-order CAVP success marker")
            failures.extend("Missing: " + line for line in expected if line not in observed)
            failures.extend("Unexpected: " + line for line in observed if line not in expected)
        if not complete_order:
            failures.append("Missing, duplicated or out-of-order suite headers")
        records.append({"name": name, "status": "PASS" if not failures else "FAIL",
                        "success_markers": len(observed), "diagnostics": failures})

    first_header = min((location for _, _, positions in matches for location in positions),
                       default=len(lines))
    prior_errors = [line for line in lines[:first_header]
                    if FAILURE.search(line) or SKIPPED.search(line) or SUCCESS.match(line)]
    if prior_errors:
        records[0]["status"] = "FAIL"
        records[0]["diagnostics"].extend("Before first suite: " + line for line in prior_errors)
    return records


def render_markdown(data: dict) -> str:
    lines = ["# QSC offline CAVP qualification", "",
             "This is **offline vector and explicitly identified self-consistency evidence**, not a NIST ACVP server verdict or CAVP certificate.", "",
             f"Run UTC: {data['timestamp_utc']}",
             f"Platform: {data['platform']}",
             f"Security class: {data['security_class']}",
             f"Source SHA-256: {data['source_digest']}",
             f"Harness SHA-256: {data['harness_digest']}", "",
             "| Suite | Status | Success markers |", "|---|---|---:|"]
    for item in data["suites"]:
        lines.append(f"| {item['name']} | {item['status']} | {item['success_markers']} |")
    lines += ["", "## Unexecuted algorithm coverage", ""]
    for item in data["not_run"]:
        lines.append(f"- NOT RUN: {item}")
    lines += ["", "## Failure diagnostics", ""]
    for item in data["suites"]:
        for diagnostic in item["diagnostics"]:
            lines.append(f"- {item['name']}: {diagnostic}")
    lines += ["", f"Overall offline runner: **{data['status']}**", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="Built qsc_cavp executable")
    parser.add_argument("--output", type=Path, default=default_output())
    parser.add_argument("--security-class", choices=("1", "3", "5"), default="3")
    parser.add_argument("--timeout", type=int, default=3600)
    args = parser.parse_args()

    if not args.binary.is_file():
        parser.error(f"Missing executable: {args.binary}")
    if not (ROOT / "dependency" / "QSC" / "Source" / "CAVP" / "KAT").is_dir():
        parser.error("CAVP/KAT is missing; expected dependency/QSC/Source/CAVP/KAT")
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    if args.output.resolve().is_relative_to(ROOT.resolve()):
        parser.error("Reports must be written outside the repository")
    args.output.mkdir(parents=True, exist_ok=True)
    result = None
    error = None
    log_path = args.output / "cavp.log"
    try:
        environment = os.environ.copy()
        environment["QSC_CAVP_NONINTERACTIVE"] = "1"
        with log_path.open("wb") as stream:
            result = subprocess.run([str(args.binary.resolve())], stdin=subprocess.DEVNULL,
                                    stdout=stream, stderr=subprocess.STDOUT, env=environment,
                                    cwd=ROOT / "dependency" / "QSC" / "Source" / "CAVP", timeout=args.timeout, check=False)
    except subprocess.TimeoutExpired:
        error = f"Executable exceeded {args.timeout} seconds"
    except OSError as exc:
        error = f"Unable to execute CAVP: {exc}"
    log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
    if error and not log:
        log = error

    suites = classify(log)
    if error is not None:
        suites.append({"name": "Harness execution", "status": "FAIL", "success_markers": 0,
                       "diagnostics": [error]})
    if result is not None and result.returncode != 0:
        suites.append({"name": "Harness exit code", "status": "FAIL", "success_markers": 0,
                       "diagnostics": [f"Process exited with code {result.returncode}"]})

    if not log_path.exists():
        log_path.write_text(log, encoding="utf-8")
    qsc_header = ROOT / "dependency" / "QSC" / "Source" / "QSC" / "qsccommon.h"
    data = {
        "type": "OFFLINE_CAVP_NOT_ACVTS",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "platform": platform.platform(),
        "security_class": args.security_class,
        "git_sha": os.environ.get("GITHUB_SHA", "not-recorded"),
        "qsc_git_sha": os.environ.get("QSC_DEPENDENCY_SHA", "not-recorded"),
        "source_digest": hashlib.sha256(qsc_header.read_bytes()).hexdigest(),
        "harness_digest": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
        "log_sha256": hashlib.sha256(log_path.read_bytes()).hexdigest(),
        "suites": suites,
        "not_run": list(UNIMPLEMENTED),
        "status": "PASS_WITH_COVERAGE_GAPS" if all(x["status"] == "PASS" for x in suites) else "FAIL",
    }
    (args.output / "results.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    report = render_markdown(data)
    (args.output / "report.md").write_text(report, encoding="utf-8")
    (args.output / "report.html").write_text(
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<title>QSC offline CAVP qualification</title><body><pre>" +
        html.escape(report) + "</pre></body></html>\n", encoding="utf-8")
    print(report)
    return 0 if data["status"] == "PASS_WITH_COVERAGE_GAPS" else 1


if __name__ == "__main__":
    sys.exit(main())
