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

"""Fail-closed checks for QSC offline evidence consolidation."""

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "combine.py"
SPEC = importlib.util.spec_from_file_location("qsc_combine", SCRIPT)
combine = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(combine)


class ConsolidationIntegrityTests(unittest.TestCase):
    def test_native_arm64_matrix_has_nine_unique_jobs(self):
        self.assertEqual(len(combine.NATIVE_EXPECTED), 9)
        self.assertIn("qsc-offline-linux-arm64-gcc-class-1", combine.NATIVE_EXPECTED)
        self.assertIn("qsc-offline-linux-arm64-clang-class-3", combine.NATIVE_EXPECTED)
        self.assertIn("qsc-offline-macos-arm64-class-5", combine.NATIVE_EXPECTED)
        self.assertFalse(combine.NATIVE_EXPECTED.intersection(combine.EXPECTED))

    def test_expected_matrix_has_six_unique_jobs(self):
        self.assertEqual(len(combine.EXPECTED), 6)
        self.assertIn("qsc-offline-windows-2022-class-5", combine.EXPECTED)

    def test_untrusted_results_cannot_override_checked_fields(self):
        forged = {"status": "PASS_WITH_COVERAGE_GAPS", "job": "injected",
                  "security_class": "5", "ecc_acvp_adapter_pass": True,
                  "local_sha_simulation_pass": True}
        verified = {"job": "real", "ecc_acvp_adapter_pass": False,
                    "local_sha_simulation_pass": False}
        merged = combine.checked_record(forged, verified)
        self.assertEqual(merged["job"], "real")
        self.assertFalse(merged["ecc_acvp_adapter_pass"])
        self.assertFalse(merged["local_sha_simulation_pass"])

    def test_v11_ecc_contract_requires_all_33_unskipped_tests(self):
        good = {"type": "OFFLINE_ECC_ACVP_ADAPTER_NOT_NIST",
                "status": "PASS_LOCAL_ADAPTER_ONLY", "total_tests": 33,
                "skipped_tests": 0, "ecdsa_p384": "TESTED"}
        self.assertTrue(combine.ecc_adapter_passes(good))
        for mutation in ({"total_tests": 24}, {"skipped_tests": 2},
                         {"ecdsa_p384": "PENDING_SOURCE_UPDATE"},
                         {"status": "PASS_PRELIMINARY_P384_PENDING"}):
            with self.subTest(mutation=mutation):
                self.assertFalse(combine.ecc_adapter_passes({**good, **mutation}))

    def test_required_stage_must_have_successful_exit_and_log(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "qualify-all.json"
            self.assertFalse(combine.all_stages_pass(path))
            good = {"type": "OFFLINE_STAGE_EXECUTION_NOT_ACVTS",
                    "status": "PASS", "stages": [
                        {"name": name, "status": "PASS", "returncode": 0,
                         "log": name + ".log"}
                        for name in combine.REQUIRED_STAGES]}
            for stage in good["stages"]:
                log = path.parent / stage["log"]
                log.write_text("PASS\n", encoding="utf-8")
                stage["log_sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
            path.write_text(json.dumps(good), encoding="utf-8")
            self.assertTrue(combine.all_stages_pass(path))
            good["stages"][0]["status"] = "SKIPPED"
            path.write_text(json.dumps(good), encoding="utf-8")
            self.assertFalse(combine.all_stages_pass(path))

    def test_source_revision_accepts_matching_pinned_commit(self):
        sha = "a" * 40
        record = {"qsc_git_sha": sha}
        self.assertTrue(combine.source_revision_matches(record, record, sha))

    def test_source_revision_rejects_cross_job_mismatch(self):
        first = {"qsc_git_sha": "a" * 40}
        second = {"qsc_git_sha": "b" * 40}
        self.assertFalse(combine.source_revision_matches(first, second, first["qsc_git_sha"]))

    def test_source_revision_rejects_missing_invalid_or_wrong_sha(self):
        sha = "a" * 40
        for value in (None, "abc", "A" * 40, "b" * 40):
            with self.subTest(sha=value):
                record = {"qsc_git_sha": value}
                self.assertFalse(combine.source_revision_matches(record, record, sha))


    @staticmethod
    def _write_complete_fixture(root: Path, sha: str, expected=None) -> None:
        """Create synthetic evidence for the complete selected CI runner matrix."""
        for name in sorted(expected if expected is not None else combine.EXPECTED):
            directory = root / name
            directory.mkdir(parents=True, exist_ok=True)
            security_class = name.rsplit("-class-", 1)[-1]
            headers = (
                "Running the NIST CAVP AES tests",
                "Running the NIST CAVP SHA2 tests",
                "Running the NIST CAVP SHA3 tests",
                "Running the NIST ACVP ML-KEM tests",
                "Running the NIST ACVP ML-DSA tests",
                "Running the NIST CAVP SLH-DSA tests",
            )
            cavp_lines = []
            for header, markers in zip(headers, combine._RUNNER.EXPECTED_SUCCESSES):
                cavp_lines.extend((header, *markers))
            cavp_log = directory / "cavp.log"
            cavp_log.write_text("\n".join(cavp_lines) + "\n", encoding="utf-8")
            (directory / "results.json").write_text(json.dumps({
                "type": "OFFLINE_CAVP_NOT_ACVTS",
                "status": "PASS_WITH_COVERAGE_GAPS",
                "security_class": security_class,
                "qsc_git_sha": sha,
                "log_sha256": hashlib.sha256(cavp_log.read_bytes()).hexdigest(),
                "suites": combine._RUNNER.classify(cavp_log.read_text())}), encoding="utf-8")
            stages = []
            for stage in combine.REQUIRED_STAGES:
                log = directory / (stage + ".log")
                log.write_text("PASS\n", encoding="utf-8")
                stages.append({"name": stage, "status": "PASS", "returncode": 0,
                               "log": log.name,
                               "log_sha256": hashlib.sha256(log.read_bytes()).hexdigest()})
            (directory / "qualify-all.json").write_text(json.dumps({
                "type": "OFFLINE_STAGE_EXECUTION_NOT_ACVTS",
                "status": "PASS",
                "qsc_git_sha": sha,
                "stages": stages}), encoding="utf-8")
            records = {
                "local-sha-vectors.json": {
                    "status": "LOCAL_SIMULATOR_NOT_NIST",
                    "results": [{"passed": True} for _ in range(10)]},
                "xof-acvp-adapter-results.json": {
                    "type": "OFFLINE_SP800_185_ACVP_ADAPTER_NOT_NIST",
                    "status": "PASS_LOCAL_ADAPTER_ONLY", "test_functions": 9},
                "kdf-acvp-adapter-results.json": {
                    "type": "OFFLINE_PBKDF_HKDF_KDA_ADAPTERS_NOT_NIST",
                    "status": "PASS_LOCAL_ADAPTER_ONLY", "test_functions": 33},
                "ecc-results.json": {
                    "type": "OFFLINE_ECC_CROSS_IMPLEMENTATION_NOT_ACVTS",
                    "algorithms": [{"status": "PASS"} for _ in range(10)]},
                "ecc-acvp-adapter-results.json": {
                    "type": "OFFLINE_ECC_ACVP_ADAPTER_NOT_NIST",
                    "status": "PASS_LOCAL_ADAPTER_ONLY", "total_tests": 33,
                    "skipped_tests": 0, "ecdsa_p384": "TESTED"},
                "pq-results.json": {
                    "type": "OFFLINE_PQ_SELF_CONSISTENCY_NOT_ACVTS",
                    "status": "PASS_SMOKE_ONLY",
                    "algorithms": [{"status": "PASS"} for _ in range(12)]},
                "aes-results.json": {
                    "type": "OFFLINE_AES_CROSS_IMPLEMENTATION_NOT_ACVTS",
                    "status": "PASS_LOCAL_INTEROPERABILITY", "test_functions": 7},
                "mlkem-results.json": {
                    "type": "OFFLINE_MLKEM_ACVP_ADAPTER_NOT_NIST",
                    "status": "PASS_LOCAL_ADAPTER_ONLY", "native_tests": 3,
                    "parameter_sets": ["512", "768", "1024"]},
                "pq-signature-results.json": {
                    "type": "OFFLINE_PQ_SIGNATURE_ACVP_ADAPTER_NOT_NIST",
                    "status": "PASS_LOCAL_ADAPTER_ONLY", "native_tests": 9,
                    "mldsa_parameter_sets": 3, "slhdsa_parameter_sets": 6},
            }
            for filename, record in records.items():
                (directory / filename).write_text(json.dumps(record), encoding="utf-8")

    @staticmethod
    def _combine(root: Path, sha: str | None, native: bool = False) -> subprocess.CompletedProcess:
        """Invoke the actual consolidated evidence gate with the requested runner matrix."""
        cmd = [sys.executable, str(SCRIPT), "--input", str(root / "input"),
               "--output", str(root / "output")]
        if sha is not None:
            cmd.extend(("--expected-qsc-sha", sha))
        if native:
            cmd.append("--native-matrix")
        return subprocess.run(cmd, check=False, capture_output=True, text=True)

    def test_native_matrix_all_nine_jobs_pass_with_immutable_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha, combine.NATIVE_EXPECTED)
            result = self._combine(root, sha, native=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads((root / "output/consolidated.json").read_text())
            self.assertTrue(report["success"])
            self.assertTrue(report["source_uniform"])
            self.assertEqual(len(report["results"]), 9)

    def test_native_matrix_rejects_missing_runner(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha, combine.NATIVE_EXPECTED)
            absent = sorted(combine.NATIVE_EXPECTED)[0]
            (root / "input" / absent / "results.json").unlink()
            result = self._combine(root, sha, native=True)
            self.assertNotEqual(result.returncode, 0)
            report = json.loads((root / "output/consolidated.json").read_text())
            self.assertFalse(report["success"])
            self.assertEqual(report["missing"], [absent])

    def test_native_matrix_rejects_cross_job_source_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha, combine.NATIVE_EXPECTED)
            target = root / "input" / sorted(combine.NATIVE_EXPECTED)[0] / "results.json"
            forged = json.loads(target.read_text())
            forged["qsc_git_sha"] = "b" * 40
            target.write_text(json.dumps(forged))
            result = self._combine(root, sha, native=True)
            self.assertNotEqual(result.returncode, 0)
            report = json.loads((root / "output/consolidated.json").read_text())
            self.assertFalse(report["source_uniform"])

    def test_native_matrix_rejects_unexpected_runner_artifact(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha, combine.NATIVE_EXPECTED)
            (root / "input" / "qsc-offline-unexpected-class-3").mkdir()
            result = self._combine(root, sha, native=True)
            self.assertNotEqual(result.returncode, 0)
            report = json.loads((root / "output/consolidated.json").read_text())
            self.assertFalse(report["success"])
            self.assertEqual(report["unexpected"], ["qsc-offline-unexpected-class-3"])

    def test_standard_matrix_rejects_unexpected_runner_artifact(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            (root / "input" / "qsc-offline-linux-arm64-gcc-class-1").mkdir()
            result = self._combine(root, sha)
            self.assertNotEqual(result.returncode, 0)
            report = json.loads((root / "output/consolidated.json").read_text())
            self.assertFalse(report["success"])
            self.assertEqual(report["unexpected"], ["qsc-offline-linux-arm64-gcc-class-1"])

    def test_native_matrix_does_not_accept_only_standard_six_jobs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            result = self._combine(root, sha, native=True)
            self.assertNotEqual(result.returncode, 0)
            report = json.loads((root / "output/consolidated.json").read_text())
            self.assertEqual(len(report["missing"]), 9)

    def test_complete_matrix_with_consistent_source_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            run = self._combine(root, sha)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            report = json.loads((root / "output/consolidated.json").read_text())
            self.assertTrue(report["success"])
            self.assertTrue(report["source_uniform"])
            self.assertEqual(len(report["results"]), 6)

    def test_complete_matrix_rejects_mismatched_job_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            path = directory / "results.json"
            record = json.loads(path.read_text())
            record["qsc_git_sha"] = "b" * 40
            path.write_text(json.dumps(record), encoding="utf-8")
            run = self._combine(root, sha)
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse(json.loads((root / "output/consolidated.json").read_text())["success"])

    def test_complete_matrix_rejects_missing_stage_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            path = directory / "qualify-all.json"
            record = json.loads(path.read_text())
            del record["qsc_git_sha"]
            path.write_text(json.dumps(record), encoding="utf-8")
            run = self._combine(root, sha)
            self.assertNotEqual(run.returncode, 0)

    def test_complete_matrix_rejects_missing_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            (directory / "results.json").unlink()
            run = self._combine(root, sha)
            self.assertNotEqual(run.returncode, 0)
            self.assertEqual(len(json.loads((root / "output/consolidated.json").read_text())["missing"]), 1)

    def test_complete_matrix_rejects_missing_stage_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            (directory / "ecc-acvp.log").unlink()
            run = self._combine(root, sha)
            self.assertNotEqual(run.returncode, 0)

    def test_complete_matrix_rejects_missing_pin_argument(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            run = self._combine(root, None)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("--expected-qsc-sha", run.stderr)


    def test_complete_matrix_rejects_changed_cavp_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            with (directory / "cavp.log").open("a", encoding="utf-8") as stream:
                stream.write("FAIL: injected failure after last suite\n")
            run = self._combine(root, sha)
            self.assertNotEqual(run.returncode, 0)

    def test_complete_matrix_rejects_cavp_log_with_recomputed_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            log = directory / "cavp.log"
            with log.open("a", encoding="utf-8") as stream:
                stream.write("FAIL: injected failure after last suite\n")
            result_path = directory / "results.json"
            result = json.loads(result_path.read_text())
            result["log_sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
            result_path.write_text(json.dumps(result), encoding="utf-8")
            run = self._combine(root, sha)
            self.assertNotEqual(run.returncode, 0)

    def test_complete_matrix_rejects_forged_cavp_suite_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            result_path = directory / "results.json"
            record = json.loads(result_path.read_text())
            record["suites"][0]["success_markers"] = 999
            result_path.write_text(json.dumps(record), encoding="utf-8")
            self.assertNotEqual(self._combine(root, sha).returncode, 0)

    def test_complete_matrix_rejects_deleted_cavp_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            (directory / "cavp.log").unlink()
            self.assertNotEqual(self._combine(root, sha).returncode, 0)

    def test_complete_matrix_rejects_modified_stage_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            (directory / "aes.log").write_text("FAIL: changed after qualification\n")
            self.assertNotEqual(self._combine(root, sha).returncode, 0)

    def test_complete_matrix_rejects_malformed_stage_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            (directory / "qualify-all.json").write_text("{ malformed json", encoding="utf-8")
            self.assertNotEqual(self._combine(root, sha).returncode, 0)

    def test_complete_matrix_rejects_zero_length_stage_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sha = "a" * 40
            self._write_complete_fixture(root / "input", sha)
            directory = root / "input" / sorted(combine.EXPECTED)[0]
            (directory / "aes.log").write_bytes(b"")
            self.assertNotEqual(self._combine(root, sha).returncode, 0)



if __name__ == "__main__":
    unittest.main()
