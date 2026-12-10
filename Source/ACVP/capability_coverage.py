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

"""Strict per-mode and per-parameter ACVP Demo coverage accounting.

Records public algorithm labels only. Never stores keys, vectors, or NIST tokens.
A passing server verdict cannot compensate for missing registered capabilities.
"""

PQ_ALGORITHMS = frozenset(("ML-KEM", "ML-DSA", "SLH-DSA"))
ECC_ALGORITHMS = frozenset(("ECDSA", "DetECDSA", "EDDSA", "XECDH", "KAS-ECC-SSC"))
AES_ALGORITHMS = frozenset(("ACVP-AES-ECB", "ACVP-AES-CBC", "ACVP-AES-CTR", "ACVP-AES-GCM"))
KDA_HKDF_REVISIONS = frozenset(("Sp800-56Cr1", "Sp800-56Cr2"))


def _str(value, description):
    if not isinstance(value, str) or not value:
        raise ValueError("Invalid ACVP " + description)
    return value


def _values(value, description):
    if not isinstance(value, list) or not value or any(
            not isinstance(item, (str, int)) or type(item) is bool for item in value):
        raise ValueError("Invalid ACVP " + description)
    if len(value) != len(set(value)):
        raise ValueError("Duplicate ACVP " + description)
    return value


def _parameters(capability):
    """Flatten discrete registered parameter sets without extrapolating ranges."""
    value = capability.get("parameterSets")
    if value is not None:
        return _values(value, "parameter sets")
    items = capability.get("capabilities")
    if not isinstance(items, list) or not items:
        raise ValueError("Missing ACVP parameter-set capabilities")
    found = []
    for entry in items:
        if not isinstance(entry, dict):
            raise ValueError("Invalid ACVP capability entry")
        found.extend(_values(entry.get("parameterSets"), "parameter sets"))
    if len(found) != len(set(found)):
        raise ValueError("Duplicate ACVP parameter-set capabilities")
    return found


def _curves(capability):
    if "curve" in capability:
        return _values(capability["curve"], "curve list")
    if "domainParameterGenerationMethods" in capability:
        return _values(capability["domainParameterGenerationMethods"], "KAS curves")
    items = capability.get("capabilities")
    if not isinstance(items, list) or not items:
        raise ValueError("Missing registered ECC curves")
    curves = []
    for entry in items:
        if not isinstance(entry, dict):
            raise ValueError("Invalid ECC capabilities")
        curves.extend(_values(entry.get("curve"), "ECC curves"))
    if len(curves) != len(set(curves)):
        raise ValueError("Duplicate registered ECC curves")
    return curves


def required_capabilities(registration):
    """Expand registered modes, parameter sets, AES variants and KDA revisions."""
    if (not isinstance(registration, list) or len(registration) != 2 or
            registration[0] != {"acvVersion": "1.0"} or
            not isinstance(registration[1], dict)):
        raise ValueError("Invalid ACVP registration envelope")
    entries = registration[1].get("algorithms")
    if not isinstance(entries, list) or not entries:
        raise ValueError("Empty ACVP algorithm registration")
    required = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Malformed ACVP capability")
        algorithm = _str(entry.get("algorithm"), "algorithm name")
        mode = entry.get("mode")
        if mode is not None:
            mode = _str(mode, "mode")
        if algorithm in PQ_ALGORITHMS:
            if mode not in ({"keyGen", "encapDecap"} if algorithm == "ML-KEM"
                            else {"keyGen", "sigGen", "sigVer"}):
                raise ValueError("Unrecognized registered PQ operation")
            revisions = {"ML-KEM": {"keyGen": "FIPS203", "encapDecap": "FIPS203-tr1"},
                         "ML-DSA": {"keyGen": "FIPS204", "sigGen": "FIPS204-tr1", "sigVer": "FIPS204"},
                         "SLH-DSA": {"keyGen": "FIPS205", "sigGen": "FIPS205", "sigVer": "FIPS205"}}
            if entry.get("revision") != revisions[algorithm][mode]:
                raise ValueError("Unsupported registered PQ revision")
            if mode in ("sigGen", "sigVer"):
                if (entry.get("signatureInterfaces") != ["external"] or
                        entry.get("preHash") != ["pure"]):
                    raise ValueError("Unsupported registered PQ signature interface")
                if mode == "sigGen" and entry.get("deterministic") != [True]:
                    raise ValueError("Unsupported registered randomized PQ signing")
                if algorithm == "ML-DSA" and mode == "sigGen" and entry.get("keyFormats") != ["expanded"]:
                    raise ValueError("Unsupported registered ML-DSA key formats")
            if algorithm == "ML-KEM" and mode == "encapDecap" and entry.get("keyFormats") != ["expanded"]:
                raise ValueError("Unsupported registered ML-KEM key formats")
            parameters = _parameters(entry)
            functions = _values(entry.get("functions"), "KEM functions") if mode == "encapDecap" else [""]
            if mode == "encapDecap" and set(functions) != {"encapsulation", "decapsulation"}:
                raise ValueError("Unsupported registered ML-KEM functions")
            variants = ((parameter, function) for parameter in parameters for function in functions)
        elif algorithm in ECC_ALGORITHMS:
            if mode is None and algorithm != "KAS-ECC-SSC":
                raise ValueError("Missing ECC operation")
            variants = ((curve, "") for curve in _curves(entry))
        elif algorithm in AES_ALGORITHMS:
            directions = _values(entry.get("direction"), "AES directions")
            lengths = _values(entry.get("keyLen"), "AES key lengths")
            if set(directions) != {"encrypt", "decrypt"} or set(lengths) != {128, 256}:
                raise ValueError("Unsupported AES registration")
            variants = (("", str(direction) + "/" + str(length)) for direction in directions for length in lengths)
        elif algorithm == "KDA":
            revision = _str(entry.get("revision"), "KDA revision")
            if mode != "HKDF" or revision not in KDA_HKDF_REVISIONS:
                raise ValueError("Unsupported registered KDA mode or revision")
            variants = ((revision, ""),)
        else:
            variants = (("", ""),)
        for parameter, detail in variants:
            key = (algorithm, mode or "", str(parameter), detail)
            if key in required:
                raise ValueError("Duplicate ACVP registered capability")
            required.add(key)
    return required


def exercised_capabilities(vector, required):
    """Validate all group identifiers and map submitted groups to registered variants.

    Unsupported or empty groups fail closed; processing a vector set alone is not
    evidence that every declared parameter set was exercised.
    """
    if (not isinstance(vector, list) or len(vector) != 2 or
            vector[0] != {"acvVersion": "1.0"} or not isinstance(vector[1], dict)):
        raise ValueError("Invalid ACVP vector envelope")
    body = vector[1]
    algorithm = _str(body.get("algorithm"), "vector algorithm")
    mode = body.get("mode") or ""
    if algorithm == "KAS-ECC-SSC" and mode == "SSC":
        mode = ""
    if not isinstance(mode, str) or type(body.get("vsId")) is not int:
        raise ValueError("Invalid ACVP vector mode or identifier")
    groups = body.get("testGroups")
    if not isinstance(groups, list) or not groups:
        raise ValueError("ACVP vector has no test groups")
    ids = set()
    covered = set()
    for group in groups:
        if (not isinstance(group, dict) or type(group.get("tgId")) is not int or
                group["tgId"] in ids or not isinstance(group.get("tests"), list) or
                not group["tests"]):
            raise ValueError("Malformed, duplicate or empty ACVP test group")
        ids.add(group["tgId"])
        tests = group["tests"]
        tcids = [case.get("tcId") if isinstance(case, dict) else None for case in tests]
        if any(type(identifier) is not int for identifier in tcids) or len(tcids) != len(set(tcids)):
            raise ValueError("Missing or duplicate ACVP test case")
        if algorithm in PQ_ALGORITHMS:
            parameter = _str(group.get("parameterSet"), "PQ parameter set")
            detail = _str(group.get("function"), "KEM function") if mode == "encapDecap" else ""
        elif algorithm in ECC_ALGORITHMS:
            parameter = _str(group.get("domainParameterGenerationMode") if
                             algorithm == "KAS-ECC-SSC" else group.get("curve"), "ECC curve")
            detail = ""
        elif algorithm in AES_ALGORITHMS:
            parameter = ""
            direction = _str(group.get("direction"), "AES direction")
            length = group.get("keyLen")
            if type(length) is not int:
                raise ValueError("Missing AES key length")
            detail = direction + "/" + str(length)
        elif algorithm == "KDA":
            parameter = _str(body.get("revision"), "KDA revision")
            if mode != "HKDF" or parameter not in KDA_HKDF_REVISIONS:
                raise ValueError("Unsupported KDA vector mode or revision")
            detail = ""
        else:
            parameter = ""
            detail = ""
        key = (algorithm, mode, parameter, detail)
        if key not in required:
            raise ValueError("Unregistered ACVP vector capability")
        covered.add(key)
    return covered


def missing_capabilities(required, exercised):
    """Return stable sanitized missing capability labels, never test inputs."""
    def label(key):
        return "/".join(str(value) for value in key if value)
    return sorted(label(key) for key in required - exercised)
