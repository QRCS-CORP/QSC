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

#include "x509_test.h"
#include <stdio.h>
#include <stdlib.h>

/*!
 * \brief Execute the named X.509 regression groups sequentially.
 *
 * \return [int] EXIT_SUCCESS when every group passes, otherwise EXIT_FAILURE.
 */
int main(void)
{
	int status;

	status = EXIT_SUCCESS;
	printf("QSA11 X.509\n");

	if (qsctest_x509_stage1_run() == true)
	{
		printf("QSA11 PASS QSA-11B-CORE-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-CORE-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_x509_stage2a_run() == true)
	{
		printf("QSA11 PASS QSA-11B-CSR-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-CSR-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_x509_stage2b_run() == true)
	{
		printf("QSA11 PASS QSA-11B-PEM-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-PEM-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_x509_stage2c_run() == true)
	{
		printf("QSA11 PASS QSA-11B-CRL-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-CRL-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_x509_stage2d_run() == true)
	{
		printf("QSA11 PASS QSA-11B-POLICY-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-POLICY-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_x509_stage3_run() == true)
	{
		printf("QSA11 PASS QSA-11B-INTEROP-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-INTEROP-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_x509_stage4a_run() == true)
	{
		printf("QSA11 PASS QSA-11B-ENCODING-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-ENCODING-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_x509_stage4b_run() == true)
	{
		printf("QSA11 PASS QSA-11B-PQC-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-PQC-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_x509_stage5_run() == true)
	{
		printf("QSA11 PASS QSA-11B-ECDSA-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-ECDSA-001\n");
		status = EXIT_FAILURE;
	}

	if (qsctest_x509_stage6_run() == true)
	{
		printf("QSA11 PASS QSA-11B-SLH-DSA-001\n");
	}
	else
	{
		printf("QSA11 FAIL QSA-11B-SLH-DSA-001\n");
		status = EXIT_FAILURE;
	}

	if (status == EXIT_SUCCESS)
	{
		printf("QSA11 SUMMARY PASS\n");
	}
	else
	{
		printf("QSA11 SUMMARY FAIL\n");
	}

	return status;
}
