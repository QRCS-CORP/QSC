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

"""Adversarial tests for strict, source-matched offline CAVP log classification."""

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from unittest.mock import patch
from pathlib import Path
import unittest

RUNNER = Path(__file__).resolve().parents[1] / "run.py"
spec = importlib.util.spec_from_file_location("qsc_acvp_runner", RUNNER)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerDetectionTests(unittest.TestCase):
    @staticmethod
    def valid_lines():
        """Generate exactly the expected suite headers and genuine CAVP markers."""
        lines = []
        headers = (
            "Running the NIST CAVP AES tests, testing AES.",
            "Running the NIST CAVP SHA2 tests, testing SHA2.",
            "Running the NIST CAVP SHA3 tests, testing SHA3.",
            "Running the NIST ACVP ML-KEM tests, testing ML-KEM.",
            "Running the NIST ACVP ML-DSA tests, testing ML-DSA.",
            "Running the NIST CAVP SLH-DSA tests, testing SLH-DSA.",
        )
        for header, successes in zip(headers, runner.EXPECTED_SUCCESSES):
            lines.append(header)
            lines.extend(successes)
        return lines

    def test_source_matched_37_marker_log_passes(self):
        records = runner.classify("\n".join(self.valid_lines()))
        self.assertEqual([row["status"] for row in records], ["PASS"] * 6)
        self.assertEqual([row["success_markers"] for row in records], [8, 3, 4, 2, 8, 12])

    def test_missing_independent_signature_marker_rejected(self):
        lines = self.valid_lines()
        lines.remove(runner.EXPECTED_SUCCESSES[-1][-1])
        self.assertEqual(runner.classify("\n".join(lines))[-1]["status"], "FAIL")

    def test_missing_all_suite_headers_fail(self):
        records = runner.classify("")
        self.assertEqual(len(records), 6)
        self.assertTrue(all(row["status"] == "FAIL" for row in records))

    def test_failure_marker_overrides_success(self):
        lines = self.valid_lines()
        lines.insert(9, "Failure! Failed AES negative test")
        self.assertEqual(runner.classify("\n".join(lines))[0]["status"], "FAIL")

    def test_explicit_fail_colon_overrides_success(self):
        lines = self.valid_lines() + ["FAIL: injected error despite clean successes"]
        self.assertEqual(runner.classify("\n".join(lines))[-1]["status"], "FAIL")

    def test_error_colon_overrides_success(self):
        lines = self.valid_lines()
        lines.insert(12, "ERROR: test process emitted a late diagnostic")
        self.assertEqual(runner.classify("\n".join(lines))[1]["status"], "FAIL")

    def test_skipped_test_overrides_success(self):
        lines = self.valid_lines()
        lines.insert(11, "SKIPPED: unsupported SHA2 test")
        self.assertEqual(runner.classify("\n".join(lines))[1]["status"], "FAIL")

    def test_ansi_colored_failure_overrides_success(self):
        lines = self.valid_lines()
        lines.insert(15, "\x1b[31mFAIL: colored error\x1b[0m")
        self.assertEqual(runner.classify("\n".join(lines))[2]["status"], "FAIL")

    def test_insufficient_success_markers_fail(self):
        log = "Running the NIST CAVP SHA2 tests\nSuccess! Passed one group\n"
        self.assertEqual(runner.classify(log)[1]["status"], "FAIL")

    def test_detects_duplicate_suite_headers(self):
        lines = self.valid_lines()
        lines.insert(1, lines[0])
        self.assertEqual(runner.classify("\n".join(lines))[0]["status"], "FAIL")

    def test_repeated_success_marker_cannot_replace_other_tests(self):
        lines = self.valid_lines()
        lines[2] = lines[1]
        self.assertEqual(runner.classify("\n".join(lines))[0]["status"], "FAIL")

    def test_unknown_success_marker_rejected(self):
        lines = self.valid_lines()
        lines.insert(3, "Success! Passed unrelated tests.")
        self.assertEqual(runner.classify("\n".join(lines))[0]["status"], "FAIL")

    def test_out_of_order_success_marker_rejected(self):
        lines = self.valid_lines()
        lines[1], lines[2] = lines[2], lines[1]
        self.assertEqual(runner.classify("\n".join(lines))[0]["status"], "FAIL")

    def test_missing_named_success_marker_rejected(self):
        lines = self.valid_lines()
        lines.pop(4)
        self.assertEqual(runner.classify("\n".join(lines))[0]["status"], "FAIL")

    def test_out_of_order_suite_headers_rejected(self):
        lines = self.valid_lines()
        second = lines[9:13]
        first = lines[:9]
        lines = second + first + lines[13:]
        self.assertTrue(any(row["status"] == "FAIL" for row in runner.classify("\n".join(lines))))

    def test_failure_before_first_header_rejected(self):
        lines = ["FAIL: early startup failure"] + self.valid_lines()
        self.assertEqual(runner.classify("\n".join(lines))[0]["status"], "FAIL")

    def test_success_before_first_header_rejected(self):
        lines = [runner.EXPECTED_SUCCESSES[0][0]] + self.valid_lines()
        self.assertEqual(runner.classify("\n".join(lines))[0]["status"], "FAIL")

    def test_pending_source_update_rejected(self):
        lines = self.valid_lines() + ["PENDING_SOURCE_UPDATE: P-384"]
        self.assertEqual(runner.classify("\n".join(lines))[-1]["status"], "FAIL")

    def test_unrecognized_suite_success_is_not_a_pass(self):
        lines = self.valid_lines() + ["Success! Passed an additional algorithm suite."]
        self.assertEqual(runner.classify("\n".join(lines))[-1]["status"], "FAIL")


class RunnerCommandTests(unittest.TestCase):
    @staticmethod
    def invoke(stdout_bytes: bytes, returncode: int = 0, timeout: bool = False):
        """Exercise the actual offline CLI and its generated evidence files."""
        with tempfile.TemporaryDirectory() as rootdir, tempfile.TemporaryDirectory() as outdir:
            root = Path(rootdir)
            output = Path(outdir)
            cavp = root / "dependency/QSC/Source/CAVP"
            kat = cavp / "KAT"
            kat.mkdir(parents=True)
            header = root / "dependency/QSC/Source/QSC/qsccommon.h"
            header.parent.mkdir(parents=True)
            header.write_text("/* test source */\n", encoding="utf-8")
            binary = root / "fake-cavp"
            binary.write_bytes(b"test executable")
            args = ["run.py", "--binary", str(binary), "--output", str(output),
                    "--security-class", "3"]

            def run_process(*positional, **kwargs):
                kwargs["stdout"].write(stdout_bytes)
                if timeout:
                    raise subprocess.TimeoutExpired(positional[0], 1)
                return subprocess.CompletedProcess(positional[0], returncode)

            with patch.object(runner, "ROOT", root), patch.object(sys, "argv", args), \
                    patch.object(runner.platform, "platform", return_value="test-platform"), \
                    patch.object(runner.subprocess, "run", side_effect=run_process):
                code = runner.main()
            result = json.loads((output / "results.json").read_text())
            return code, result, (output / "cavp.log").read_bytes(), \
                (output / "report.md").read_text(), (output / "report.html").read_text()

    def test_exact_source_markers_produce_offline_pass(self):
        raw = ("\n".join(RunnerDetectionTests.valid_lines()) + "\n").encode()
        code, result, log, md, html = self.invoke(raw)
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "PASS_WITH_COVERAGE_GAPS")
        self.assertEqual(len(result["suites"]), 6)
        self.assertEqual(result["log_sha256"], hashlib.sha256(log).hexdigest())
        self.assertIn("NOT RUN", md)
        self.assertIn("<html", html)

    def test_false_zero_exit_with_fail_colon_rejected(self):
        lines = RunnerDetectionTests.valid_lines() + ["FAIL: late unreported error"]
        code, result, _, _, _ = self.invoke(("\n".join(lines) + "\n").encode())
        self.assertEqual(code, 1)
        self.assertEqual(result["status"], "FAIL")

    def test_nonzero_process_exit_never_passes(self):
        lines = RunnerDetectionTests.valid_lines()
        code, result, _, _, _ = self.invoke(("\n".join(lines) + "\n").encode(), 7)
        self.assertEqual(code, 1)
        self.assertEqual(result["suites"][-1]["name"], "Harness exit code")

    def test_timeout_never_promotes_partial_log(self):
        raw = ("\n".join(RunnerDetectionTests.valid_lines()) + "\n").encode()
        code, result, _, _, _ = self.invoke(raw, timeout=True)
        self.assertEqual(code, 1)
        self.assertEqual(result["suites"][-1]["name"], "Harness execution")



if __name__ == "__main__":
    unittest.main()
