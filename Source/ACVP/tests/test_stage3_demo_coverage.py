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

"""Offline simulated NIST Demo tests for exact capability completion."""

import unittest
from unittest.mock import patch

import demo_client as client

SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def envelope(algorithms):
    return [{"acvVersion": "1.0"}, {"isSample": True, "algorithms": algorithms}]


def pq(algorithm, mode, params, functions=None):
    revisions = {"ML-KEM": {"keyGen": "FIPS203", "encapDecap": "FIPS203-tr1"},
                 "ML-DSA": {"keyGen": "FIPS204", "sigGen": "FIPS204-tr1", "sigVer": "FIPS204"},
                 "SLH-DSA": {"keyGen": "FIPS205", "sigGen": "FIPS205", "sigVer": "FIPS205"}}
    result = {"algorithm": algorithm, "mode": mode, "revision": revisions[algorithm][mode],
              "parameterSets": params}
    if mode in ("sigGen", "sigVer"):
        result.update(signatureInterfaces=["external"], preHash=["pure"])
        if mode == "sigGen":
            result["deterministic"] = [True]
            if algorithm == "ML-DSA":
                result["keyFormats"] = ["expanded"]
    if functions is not None:
        result.update(functions=functions, keyFormats=["expanded"])
    return result


def vector(vsid, name, mode=None, groups=None):
    payload = {"vsId": vsid, "algorithm": name, "revision": "FIPS203",
               "testGroups": groups if groups is not None else [group(1)]}
    if mode is not None:
        payload["mode"] = mode
    return [{"acvVersion": "1.0"}, payload]


def group(gid, **parameters):
    return {"tgId": gid, "testType": "AFT", "tests": [{"tcId": 1}], **parameters}


class FakeTransport:
    def __init__(self, vectors):
        self.session = "/acvp/v1/testSessions/42"
        self.vectors = {self.session + "/vectorSets/" + str(item[1]["vsId"]): item for item in vectors}
        self.calls = []

    def request(self, method, path, token=None, body=None):
        self.calls.append((method, path, body))
        if method == "POST" and path == "/acvp/v1/login":
            return [{"acvVersion": "1.0"}, {"accessToken": "secret-login"}]
        if method == "POST" and path == "/acvp/v1/testSessions":
            return [{"acvVersion": "1.0"}, {"url": self.session,
                    "vectorSetUrls": list(self.vectors), "accessToken": "secret-session"}]
        if method == "GET" and path in self.vectors:
            return self.vectors[path]
        if method == "POST" and path.endswith("/results") and path[:-8] in self.vectors:
            return [{"acvVersion": "1.0"}, {}]
        if method == "GET" and path == self.session + "/results":
            return [{"acvVersion": "1.0"}, {"passed": True, "results": [
                {"vectorSetUrl": name, "status": "passed"} for name in self.vectors]}]
        raise AssertionError("Unexpected transport operation")

    def verdict_requested(self):
        return any(path == self.session + "/results" for _, path, _ in self.calls)


def run(reg, vectors, selected):
    transport = FakeTransport(vectors)
    with patch.object(client, "registration", return_value=envelope(reg)):
        with patch.object(client, "build_response", side_effect=lambda request, qsc: [
                {"acvVersion": "1.0"}, {"vsId": request[1]["vsId"], "testGroups": []}]):
            result = client.execute(transport, object(), SEED, tuple(selected), poll_count=1)
    return result, transport


class DemoCoverageIntegrityTests(unittest.TestCase):
    def test_default_registration_has_complete_discrete_matrix(self):
        from capability_coverage import required_capabilities
        selected = tuple(client.DEFAULT_ALGORITHMS)
        requirements = required_capabilities(client.registration(selected))
        self.assertEqual(len(requirements), 63)
        self.assertEqual(len([key for key in requirements if key[0] == "ML-KEM"]), 9)
        self.assertEqual(len([key for key in requirements if key[0] == "ML-DSA"]), 9)
        self.assertEqual(len([key for key in requirements if key[0] == "SLH-DSA"]), 18)

    def test_single_hash_remains_allowed(self):
        report, server = run([{"algorithm": "SHA2-256"}],
                             [vector(91, "SHA2-256")], ["SHA2-256"])
        self.assertEqual(report["status"], "PASS_DEMO_SAMPLE")
        self.assertTrue(server.verdict_requested())

    def test_mlkem_missing_modes_are_not_server_passes(self):
        registered = [pq("ML-KEM", "keyGen", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]),
                      pq("ML-KEM", "encapDecap", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
                         ["encapsulation", "decapsulation"])]
        report, server = run(registered, [vector(91, "ML-KEM", "keyGen",
                                                  [group(1, parameterSet="ML-KEM-512")])], ["ML-KEM"])
        self.assertEqual(report["status"], "FAIL_INCOMPLETE_ALGORITHM_COVERAGE")
        self.assertEqual(len(report["missing_capabilities"]), 8)
        self.assertFalse(server.verdict_requested())

    def test_mlkem_complete_modes_and_parameters_pass(self):
        parameters = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
        registered = [pq("ML-KEM", "keyGen", parameters),
                      pq("ML-KEM", "encapDecap", parameters, ["encapsulation", "decapsulation"])]
        generated = [vector(91, "ML-KEM", "keyGen",
                            [group(i+1, parameterSet=p) for i, p in enumerate(parameters)])]
        generated += [vector(92, "ML-KEM", "encapDecap",
                             [group(i+1, parameterSet=p, function=function)
                              for i, (p, function) in enumerate((p, f) for p in parameters
                                                                   for f in ("encapsulation", "decapsulation"))])]
        report, server = run(registered, generated, ["ML-KEM"])
        self.assertEqual(report["status"], "PASS_DEMO_SAMPLE")
        self.assertTrue(server.verdict_requested())

    def test_mldsa_missing_parameter_set_cannot_pass(self):
        parameters = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
        reg = [pq("ML-DSA", mode, parameters)
               for mode in ("keyGen", "sigGen", "sigVer")]
        req = [vector(i+91, "ML-DSA", mode,
                      [group(j+1, parameterSet=p) for j, p in enumerate(parameters[:2])])
               for i, mode in enumerate(("keyGen", "sigGen", "sigVer"))]
        report, server = run(reg, req, ["ML-DSA"])
        self.assertEqual(report["status"], "FAIL_INCOMPLETE_ALGORITHM_COVERAGE")
        self.assertEqual(len(report["missing_capabilities"]), 3)
        self.assertFalse(server.verdict_requested())

    def test_slhdsa_missing_shake_variant_cannot_pass(self):
        params = ["SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s",
                  "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"]
        reg = [pq("SLH-DSA", mode, params)
               for mode in ("keyGen", "sigGen", "sigVer")]
        req = [vector(i+91, "SLH-DSA", mode,
                      [group(j+1, parameterSet=p) for j, p in enumerate(params[:5])])
               for i, mode in enumerate(("keyGen", "sigGen", "sigVer"))]
        report, _ = run(reg, req, ["SLH-DSA"])
        self.assertEqual(report["status"], "FAIL_INCOMPLETE_ALGORITHM_COVERAGE")
        self.assertEqual(len(report["missing_capabilities"]), 3)

    def test_aes_missing_direction_and_key_lengths_cannot_pass(self):
        reg = [{"algorithm": "ACVP-AES-GCM", "direction": ["encrypt", "decrypt"],
                "keyLen": [128, 256]}]
        report, _ = run(reg, [vector(91, "ACVP-AES-GCM", groups=[group(1, direction="encrypt", keyLen=128)])],
                        ["ACVP-AES-GCM"])
        self.assertEqual(report["status"], "FAIL_INCOMPLETE_ALGORITHM_COVERAGE")
        self.assertEqual(len(report["missing_capabilities"]), 3)

    def test_ecc_requires_all_registered_curves_not_only_mode(self):
        reg = [{"algorithm": "ECDSA", "mode": "sigVer", "capabilities": [
            {"curve": ["P-256"]}, {"curve": ["P-384"]}, {"curve": ["P-521"]}]}]
        report, _ = run(reg, [vector(91, "ECDSA", "sigVer", [group(1, curve="P-256")])], ["ECDSA"])
        self.assertEqual(report["status"], "FAIL_INCOMPLETE_ALGORITHM_COVERAGE")
        self.assertEqual(len(report["missing_capabilities"]), 2)
        self.assertEqual(report["missing_ecc_modes"], [])

    def test_kas_ssc_registered_without_mode_accepts_ssc_vector(self):
        reg = [{"algorithm": "KAS-ECC-SSC", "domainParameterGenerationMethods": ["P-256"]}]
        vv = vector(91, "KAS-ECC-SSC", "SSC",
                    [group(1, domainParameterGenerationMode="P-256")])
        report, server = run(reg, [vv], ["KAS-ECC-SSC"])
        self.assertEqual(report["status"], "PASS_DEMO_SAMPLE")
        self.assertTrue(server.verdict_requested())

    def test_malformed_group_rejected_before_submission(self):
        reg = [pq("ML-KEM", "keyGen", ["ML-KEM-512"])]
        req = vector(91, "ML-KEM", "keyGen", [group(1, parameterSet="ML-KEM-512")])
        req[1]["testGroups"][0]["tests"] = []
        report, server = run(reg, [req], ["ML-KEM"])
        self.assertEqual(report["status"], "FAIL_OR_UNSUPPORTED_VECTOR")
        self.assertFalse(any(path.endswith("/results") and method == "POST"
                             for method, path, _ in server.calls))

    def test_reports_do_not_contain_vector_secret_fields(self):
        reg = [pq("ML-KEM", "keyGen", ["ML-KEM-512", "ML-KEM-768"])]
        vv = vector(91, "ML-KEM", "keyGen", [group(1, parameterSet="ML-KEM-512")])
        vv[1]["testGroups"][0]["tests"][0]["dk"] = "SECRET_IDENTIFIER"
        report, _ = run(reg, [vv], ["ML-KEM"])
        self.assertNotIn("SECRET_IDENTIFIER", str(report))
        self.assertNotIn("secret-session", str(report))

    def test_unregistered_parameter_fails_without_submitting(self):
        reg = [pq("ML-KEM", "keyGen", ["ML-KEM-512"])]
        vv = vector(91, "ML-KEM", "keyGen", [group(1, parameterSet="ML-KEM-999")])
        report, server = run(reg, [vv], ["ML-KEM"])
        self.assertEqual(report["status"], "FAIL_OR_UNSUPPORTED_VECTOR")
        self.assertFalse(server.verdict_requested())


if __name__ == "__main__":
    unittest.main()
