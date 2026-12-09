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

"""Fail-closed parameter and mode coverage tests for NIST Demo transcripts."""

import copy
import unittest

from capability_coverage import exercised_capabilities, missing_capabilities, required_capabilities


PARAMETERS = {
    "ML-KEM": ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
    "ML-DSA": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
    "SLH-DSA": ["SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
                "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
                "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"],
}


def registration(entries):
    return [{"acvVersion": "1.0"}, {"isSample": True, "algorithms": entries}]


def capability(algorithm, mode, parameters, functions=None):
    revisions = {"ML-KEM": {"keyGen": "FIPS203", "encapDecap": "FIPS203-tr1"},
                 "ML-DSA": {"keyGen": "FIPS204", "sigGen": "FIPS204-tr1", "sigVer": "FIPS204"},
                 "SLH-DSA": {"keyGen": "FIPS205", "sigGen": "FIPS205", "sigVer": "FIPS205"}}
    result = {"algorithm": algorithm, "mode": mode, "parameterSets": parameters,
              "revision": revisions[algorithm][mode]}
    if mode in ("sigGen", "sigVer"):
        result["signatureInterfaces"] = ["external"]
        result["preHash"] = ["pure"]
        if mode == "sigGen":
            result["deterministic"] = [True]
            if algorithm == "ML-DSA":
                result["keyFormats"] = ["expanded"]
    if functions is not None:
        result["functions"] = functions
        result["keyFormats"] = ["expanded"]
    return result


def vector(algorithm, mode, parameters=None, function=None, vsid=77, case_count=1):
    group = {"tgId": 1, "tests": [{"tcId": i + 1} for i in range(case_count)]}
    if parameters is not None:
        group["parameterSet"] = parameters
    if function is not None:
        group["function"] = function
    body = {"vsId": vsid, "algorithm": algorithm, "testGroups": [group]}
    if mode:
        body["mode"] = mode
    return [{"acvVersion": "1.0"}, body]


class CapabilityCoverageTests(unittest.TestCase):
    def test_all_mlkem_registered_variants_are_distinct(self):
        required = required_capabilities(registration([
            capability("ML-KEM", "keyGen", PARAMETERS["ML-KEM"]),
            capability("ML-KEM", "encapDecap", PARAMETERS["ML-KEM"],
                       ["encapsulation", "decapsulation"])]))
        self.assertEqual(len(required), 9)
        seen = set()
        for parameter in PARAMETERS["ML-KEM"]:
            seen.update(exercised_capabilities(vector("ML-KEM", "keyGen", parameter), required))
            seen.update(exercised_capabilities(vector("ML-KEM", "encapDecap", parameter,
                                                     "encapsulation"), required))
            seen.update(exercised_capabilities(vector("ML-KEM", "encapDecap", parameter,
                                                     "decapsulation"), required))
        self.assertFalse(missing_capabilities(required, seen))

    def test_missing_mlkem_decapsulation_detected(self):
        required = required_capabilities(registration([
            capability("ML-KEM", "encapDecap", PARAMETERS["ML-KEM"],
                       ["encapsulation", "decapsulation"])]))
        seen = set()
        for parameter in PARAMETERS["ML-KEM"]:
            seen.update(exercised_capabilities(vector("ML-KEM", "encapDecap", parameter,
                                                     "encapsulation"), required))
        self.assertEqual(len(missing_capabilities(required, seen)), 3)

    def test_mldsa_requires_all_three_modes_per_parameter(self):
        items = [capability("ML-DSA", mode, PARAMETERS["ML-DSA"])
                 for mode in ("keyGen", "sigGen", "sigVer")]
        required = required_capabilities(registration(items))
        self.assertEqual(len(required), 9)
        seen = set()
        for mode in ("keyGen", "sigGen", "sigVer"):
            for parameter in PARAMETERS["ML-DSA"]:
                seen.update(exercised_capabilities(vector("ML-DSA", mode, parameter), required))
        self.assertEqual(seen, required)

    def test_slhdsa_requires_six_parameter_sets_in_each_mode(self):
        items = [capability("SLH-DSA", mode, PARAMETERS["SLH-DSA"])
                 for mode in ("keyGen", "sigGen", "sigVer")]
        required = required_capabilities(registration(items))
        self.assertEqual(len(required), 18)
        seen = exercised_capabilities(vector("SLH-DSA", "keyGen", "SLH-DSA-SHAKE-128s"), required)
        self.assertEqual(len(missing_capabilities(required, seen)), 17)

    def test_dsa_nested_parameter_set_registration(self):
        entry = capability("ML-DSA", "sigGen", PARAMETERS["ML-DSA"])
        del entry["parameterSets"]
        entry["capabilities"] = [{"parameterSets": PARAMETERS["ML-DSA"]}]
        self.assertEqual(len(required_capabilities(registration([entry]))), 3)

    def test_single_hash_is_not_exhaustive_output_range(self):
        self.assertEqual(len(required_capabilities(registration([
            {"algorithm": "SHAKE-256", "revision": "FIPS202", "outputLen": [128, 256]}]))), 1)

    def test_aes_requires_both_directions_and_key_sizes(self):
        entry = {"algorithm": "ACVP-AES-GCM", "direction": ["encrypt", "decrypt"],
                 "keyLen": [128, 256]}
        required = required_capabilities(registration([entry]))
        self.assertEqual(len(required), 4)
        vv = vector("ACVP-AES-GCM", None)
        vv[1]["testGroups"][0].update(direction="encrypt", keyLen=128)
        self.assertEqual(len(exercised_capabilities(vv, required)), 1)
        self.assertEqual(len(missing_capabilities(required, exercised_capabilities(vv, required))), 3)

    def test_ecc_requires_every_registered_curve(self):
        required = required_capabilities(registration([
            {"algorithm": "ECDSA", "mode": "sigVer", "capabilities": [
                {"curve": ["P-256"]}, {"curve": ["P-384"]}, {"curve": ["P-521"]}]}]))
        vv = vector("ECDSA", "sigVer")
        vv[1]["testGroups"][0]["curve"] = "P-256"
        self.assertEqual(len(missing_capabilities(required, exercised_capabilities(vv, required))), 2)

    def test_kas_ecc_group_uses_domain_parameter_field(self):
        required = required_capabilities(registration([{
            "algorithm": "KAS-ECC-SSC", "domainParameterGenerationMethods": ["P-256"]}]))
        vv = vector("KAS-ECC-SSC", "SSC")
        vv[1]["testGroups"][0]["domainParameterGenerationMode"] = "P-256"
        self.assertEqual(exercised_capabilities(vv, required), required)

    def test_unregistered_parameter_rejected(self):
        required = required_capabilities(registration([
            capability("ML-KEM", "keyGen", PARAMETERS["ML-KEM"])]))
        with self.assertRaises(ValueError):
            exercised_capabilities(vector("ML-KEM", "keyGen", "ML-KEM-2048"), required)

    def test_unregistered_mode_rejected(self):
        required = required_capabilities(registration([
            capability("ML-DSA", "keyGen", PARAMETERS["ML-DSA"])]))
        with self.assertRaises(ValueError):
            exercised_capabilities(vector("ML-DSA", "sigVer", "ML-DSA-44"), required)

    def test_unsupported_kem_function_rejected(self):
        required = required_capabilities(registration([
            capability("ML-KEM", "encapDecap", PARAMETERS["ML-KEM"],
                       ["encapsulation", "decapsulation"])]))
        with self.assertRaises(ValueError):
            exercised_capabilities(vector("ML-KEM", "encapDecap", "ML-KEM-512", "random"), required)

    def test_registered_duplicate_mode_rejected(self):
        entry = capability("ML-DSA", "keyGen", PARAMETERS["ML-DSA"])
        with self.assertRaises(ValueError):
            required_capabilities(registration([entry, copy.deepcopy(entry)]))

    def test_duplicate_registered_parameters_rejected(self):
        with self.assertRaises(ValueError):
            required_capabilities(registration([
                capability("ML-DSA", "keyGen", ["ML-DSA-44", "ML-DSA-44"])]))

    def test_rejects_unimplemented_randomized_mldsa_registration(self):
        entry = capability("ML-DSA", "sigGen", PARAMETERS["ML-DSA"])
        entry["deterministic"] = [True, False]
        with self.assertRaises(ValueError):
            required_capabilities(registration([entry]))

    def test_rejects_unimplemented_slhdsa_prehash(self):
        entry = capability("SLH-DSA", "sigVer", PARAMETERS["SLH-DSA"])
        entry["preHash"] = ["pure", "preHash"]
        with self.assertRaises(ValueError):
            required_capabilities(registration([entry]))

    def test_rejects_unsupported_mlkem_revision(self):
        entry = capability("ML-KEM", "keyGen", PARAMETERS["ML-KEM"])
        entry["revision"] = "FIPS203-tr1"
        with self.assertRaises(ValueError):
            required_capabilities(registration([entry]))

    def test_rejects_unsupported_mlkem_key_format(self):
        entry = capability("ML-KEM", "encapDecap", PARAMETERS["ML-KEM"],
                           ["encapsulation", "decapsulation"])
        entry["keyFormats"] = ["seed"]
        with self.assertRaises(ValueError):
            required_capabilities(registration([entry]))

    def test_invalid_kem_registration_rejected(self):
        with self.assertRaises(ValueError):
            required_capabilities(registration([
                capability("ML-KEM", "encapDecap", PARAMETERS["ML-KEM"],
                           ["encapsulation"])]))

    def test_empty_groups_rejected(self):
        required = required_capabilities(registration([
            capability("ML-DSA", "keyGen", PARAMETERS["ML-DSA"])]))
        vv = vector("ML-DSA", "keyGen", "ML-DSA-44")
        vv[1]["testGroups"] = []
        with self.assertRaises(ValueError):
            exercised_capabilities(vv, required)

    def test_empty_tests_rejected(self):
        required = required_capabilities(registration([
            capability("ML-DSA", "keyGen", PARAMETERS["ML-DSA"])]))
        vv = vector("ML-DSA", "keyGen", "ML-DSA-44")
        vv[1]["testGroups"][0]["tests"] = []
        with self.assertRaises(ValueError):
            exercised_capabilities(vv, required)

    def test_duplicate_test_identifiers_rejected(self):
        required = required_capabilities(registration([
            capability("ML-DSA", "keyGen", PARAMETERS["ML-DSA"])]))
        vv = vector("ML-DSA", "keyGen", "ML-DSA-44", case_count=2)
        vv[1]["testGroups"][0]["tests"][1]["tcId"] = 1
        with self.assertRaises(ValueError):
            exercised_capabilities(vv, required)

    def test_duplicate_group_identifiers_rejected(self):
        required = required_capabilities(registration([
            capability("ML-DSA", "keyGen", PARAMETERS["ML-DSA"])]))
        vv = vector("ML-DSA", "keyGen", "ML-DSA-44")
        vv[1]["testGroups"].append(copy.deepcopy(vv[1]["testGroups"][0]))
        with self.assertRaises(ValueError):
            exercised_capabilities(vv, required)

    def test_missing_ecc_curve_rejected(self):
        required = required_capabilities(registration([
            {"algorithm": "XECDH", "mode": "keyGen", "curve": ["Curve25519"]}]))
        with self.assertRaises(ValueError):
            exercised_capabilities(vector("XECDH", "keyGen"), required)

    def test_missing_aes_direction_rejected(self):
        required = required_capabilities(registration([
            {"algorithm": "ACVP-AES-ECB", "direction": ["encrypt", "decrypt"],
             "keyLen": [128, 256]}]))
        with self.assertRaises(ValueError):
            exercised_capabilities(vector("ACVP-AES-ECB", None), required)

    def test_secret_values_not_stored_in_coverage_labels(self):
        required = required_capabilities(registration([
            capability("ML-DSA", "sigGen", PARAMETERS["ML-DSA"])]))
        vv = vector("ML-DSA", "sigGen", "ML-DSA-44")
        vv[1]["testGroups"][0]["tests"][0]["sk"] = "DEADBEEF"
        items = missing_capabilities(required, exercised_capabilities(vv, required))
        self.assertNotIn("DEADBEEF", repr(items))

    def test_wrong_protocol_envelope_rejected(self):
        with self.assertRaises(ValueError):
            required_capabilities([{"acvVersion": "2.0"}, {"algorithms": [
                {"algorithm": "SHA2-256"}]}])

    def test_vector_with_boolean_identifier_rejected(self):
        required = required_capabilities(registration([{"algorithm": "SHA2-256"}]))
        vv = vector("SHA2-256", None)
        vv[1]["vsId"] = True
        with self.assertRaises(ValueError):
            exercised_capabilities(vv, required)


if __name__ == "__main__":
    unittest.main()
