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

"""Read-only FIPS 203/204/205 native API coverage preflight.

Checks function declarations, not compiled symbols, tests or NIST validation.
"""

import re
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3]
QSC_ROOT = ROOT / "dependency" / "QSC" / "Source" / "QSC"
if not QSC_ROOT.is_dir():
    QSC_ROOT = ROOT / "Source" / "QSC"


def exported(header: str, function: str) -> bool:
    data = (QSC_ROOT / header).read_text(encoding="utf-8")
    pattern = r"QSC_EXPORT_API\s+[^;]*?\b" + re.escape(function) + r"\s*\("
    return re.search(pattern, data, re.MULTILINE) is not None


class NativeApiCoverageTests(unittest.TestCase):
    def test_fips203_all_three_mlkem_native_apis(self):
        for parameter in (512, 768, 1024):
            with self.subTest(parameter=parameter):
                header = "kyber" + str(parameter) + ".h"
                prefix = "qsc_kyber" + str(parameter) + "_"
                self.assertTrue(exported(header, prefix + "generate_seeded_keypair"))
                self.assertTrue(exported(header, prefix + "seeded_encapsulate"))
                self.assertTrue(exported(header, prefix + "decapsulate"))

    def test_fips204_all_three_mldsa_native_apis(self):
        for parameter in (44, 65, 87):
            with self.subTest(parameter=parameter):
                prefix = "qsc_dilithium" + str(parameter) + "_"
                self.assertTrue(exported("dilithium.h", prefix + "seeded_generate_keypair"))
                self.assertTrue(exported("dilithium.h", prefix + "sign_ex"))
                self.assertTrue(exported("dilithium.h", prefix + "verify_ex"))

    def test_fips205_all_six_slhdsa_shake_native_apis(self):
        for parameter in ("128s", "128f", "192s", "192f", "256s", "256f"):
            with self.subTest(parameter=parameter):
                prefix = "qsc_sphincsplus_shake" + parameter + "_"
                self.assertTrue(exported("sphincsplus.h", prefix + "generate_seeded_keypair"))
                self.assertTrue(exported("sphincsplus.h", prefix + "sign_detached_deterministic"))
                self.assertTrue(exported("sphincsplus.h", prefix + "verify_detached"))


if __name__ == "__main__":
    unittest.main()
