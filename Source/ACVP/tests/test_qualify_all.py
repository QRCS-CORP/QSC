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

"""Exercise the fixed-order, fail-closed QSC offline orchestrator."""

import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "qualify_all.py"
SPEC = importlib.util.spec_from_file_location("qsc_qualify_all", SCRIPT)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class QualificationOrchestrationTests(unittest.TestCase):
    @staticmethod
    def fake_run(output: str, returncode: int = 0):
        """Provide subprocess stdout to the actual configured stage log stream."""
        def execute(*args, **kwargs):
            kwargs["stdout"].write(output)
            return subprocess.CompletedProcess(args[0], returncode)
        return execute

    @staticmethod
    def complete_fixture(root: Path):
        """Create eleven ordered, checkable stage records."""
        qualification = runner.Qualification(root / "build", root, "3", True)
        for name in runner.REQUIRED_STAGES:
            content = "PASS: source-verified output\n"
            log = root / (name + ".log")
            log.write_text(content, encoding="utf-8")
            qualification.stages.append({
                "name": name, "status": "PASS", "returncode": 0,
                "log": log.name, "log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
            })
        return qualification

    def test_success_stage_records_real_exit_code_and_log_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            qualification = runner.Qualification(root / "build", root, "3", True)
            complete = "Ran 4 tests in 0.01s\n\nOK\n"
            with patch.object(runner.subprocess, "run", side_effect=self.fake_run(complete)):
                qualification.run_stage("python-regression", ["test"])
            self.assertEqual(qualification.stages[0]["status"], "PASS")
            self.assertEqual(qualification.stages[0]["returncode"], 0)
            self.assertEqual(qualification.stages[0]["log_sha256"],
                             hashlib.sha256((root / "python-regression.log").read_bytes()).hexdigest())

    def test_failed_stage_does_not_abort_next_stage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            qualification = runner.Qualification(root / "build", root, "3", True)
            with patch.object(runner.subprocess, "run", side_effect=[
                    subprocess.CompletedProcess([], 2), subprocess.CompletedProcess([], 0)]):
                qualification.run_stage("python-regression", ["false"])
                qualification.run_stage("sha-hmac", ["true"])
            self.assertEqual([stage["status"] for stage in qualification.stages],
                             ["FAIL", "FAIL"])
            self.assertFalse(qualification.save())

    def test_pending_source_is_never_a_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            qualification = runner.Qualification(root / "build", root, "1", False)
            qualification.run_stage("legacy-cavp", ["should-not-run"], available=False)
            self.assertEqual(qualification.stages[0]["status"], "PENDING_SOURCE_UPDATE")
            self.assertFalse(qualification.save())

    def test_timeout_is_failure_and_subsequent_stage_can_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            qualification = runner.Qualification(root / "build", root, "5", True)
            with patch.object(runner.subprocess, "run", side_effect=[
                    subprocess.TimeoutExpired("test", 1), subprocess.CompletedProcess([], 0)]):
                qualification.run_stage("python-regression", ["timeout"])
                qualification.run_stage("sha-hmac", ["success"])
            self.assertEqual(qualification.stages[0]["status"], "FAIL")
            self.assertEqual(qualification.stages[1]["status"], "FAIL")

    def test_zero_exit_explicit_fail_marker_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = runner.Qualification(root / "build", root, "3", True)
            with patch.object(runner.subprocess, "run",
                              side_effect=self.fake_run("PASS: one test\nFAIL: second test\n")):
                q.run_stage("aes", ["test"])
            self.assertEqual(q.stages[0]["status"], "FAIL")

    def test_zero_exit_error_marker_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = runner.Qualification(root / "build", root, "3", True)
            with patch.object(runner.subprocess, "run",
                              side_effect=self.fake_run("ERROR: test failure\n")):
                q.run_stage("sha-hmac", ["test"])
            self.assertEqual(q.stages[0]["status"], "FAIL")

    def test_zero_exit_skipped_case_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = runner.Qualification(root / "build", root, "3", True)
            with patch.object(runner.subprocess, "run",
                              side_effect=self.fake_run("PASS: first\nSKIPPED: second\n")):
                q.run_stage("mlkem-acvp", ["test"])
            self.assertEqual(q.stages[0]["status"], "FAIL")

    def test_unittest_skip_count_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = runner.Qualification(root / "build", root, "3", True)
            output = "Ran 3 tests in 0.01s\n\nOK (skipped=1)\n"
            with patch.object(runner.subprocess, "run", side_effect=self.fake_run(output)):
                q.run_stage("python-regression", ["test"])
            self.assertEqual(q.stages[0]["status"], "FAIL")

    def test_zero_exit_blank_log_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = runner.Qualification(root / "build", root, "3", True)
            with patch.object(runner.subprocess, "run", side_effect=self.fake_run("")):
                q.run_stage("aes", ["test"])
            self.assertEqual(q.stages[0]["status"], "FAIL")

    def test_unittest_zero_exit_without_completion_marker_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = runner.Qualification(root / "build", root, "3", True)
            with patch.object(runner.subprocess, "run",
                              side_effect=self.fake_run("PASS: looks okay\n")):
                q.run_stage("python-regression", ["test"])
            self.assertEqual(q.stages[0]["status"], "FAIL")

    def test_exact_11_ordered_stages_save(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = self.complete_fixture(root)
            self.assertTrue(q.save())

    def test_duplicate_stage_cannot_satisfy_required_matrix(self):
        with tempfile.TemporaryDirectory() as directory:
            q = self.complete_fixture(Path(directory))
            q.stages[1] = dict(q.stages[0])
            self.assertFalse(q.save())

    def test_out_of_order_stage_cannot_satisfy_required_matrix(self):
        with tempfile.TemporaryDirectory() as directory:
            q = self.complete_fixture(Path(directory))
            q.stages[0], q.stages[1] = q.stages[1], q.stages[0]
            self.assertFalse(q.save())

    def test_missing_stage_cannot_satisfy_required_matrix(self):
        with tempfile.TemporaryDirectory() as directory:
            q = self.complete_fixture(Path(directory))
            q.stages.pop()
            self.assertFalse(q.save())

    def test_modified_stage_log_cannot_satisfy_required_matrix(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = self.complete_fixture(root)
            (root / "aes.log").write_text("PASS: edited after capture\n", encoding="utf-8")
            self.assertFalse(q.save())

    def test_complete_marker_never_promotes_preliminary_build(self):
        with tempfile.TemporaryDirectory() as directory:
            q = self.complete_fixture(Path(directory))
            q.ready = False
            self.assertFalse(q.save())

    def test_unittest_empty_test_run_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = runner.Qualification(root / "build", root, "3", True)
            with patch.object(runner.subprocess, "run",
                              side_effect=self.fake_run("Ran 0 tests in 0s\nOK\n")):
                q.run_stage("python-regression", ["test"])
            self.assertEqual(q.stages[0]["status"], "FAIL")

    def test_real_zero_exit_process_with_failure_line_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = runner.Qualification(root / "build", root, "3", True)
            q.run_stage("sha-hmac", [sys.executable, "-c",
                                      "print('PASS: one\\nFAIL: injected failure')"])
            self.assertEqual(q.stages[0]["returncode"], 0)
            self.assertEqual(q.stages[0]["status"], "FAIL")

    def test_real_zero_exit_process_with_pass_line_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            q = runner.Qualification(root / "build", root, "3", True)
            q.run_stage("sha-hmac", [sys.executable, "-c", "print('PASS: child process')"])
            self.assertEqual(q.stages[0]["returncode"], 0)
            self.assertEqual(q.stages[0]["status"], "PASS")



if __name__ == "__main__":
    unittest.main()
