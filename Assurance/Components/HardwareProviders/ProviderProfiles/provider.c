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

/*! \file provider.c
 * \brief Existing, unchanged QRCS provider contract suites; public synthetic fixtures.
 */
#include "hwatecc_test.h"
#include "hwse050_test.h"
#include "hwpsa_test.h"
#include "hwplatform_test.h"
#include "hwncrypt_test.h"
#include "hwtpm_test.h"
#include "hwtpmquote_test.h"
#include "testutils.h"
#include <stdio.h>

/*! \brief Execute separately named existing provider tests directly.
 * \return Zero when each applicable suite passes, nonzero otherwise.
 */
int main(void)
{
	int failures;

	failures = 0;
	qsctest_print_line("QSA-14C provider");

	if (qsctest_hwatecc_run())
	{
		qsctest_print_line("PASS QSA-14C-PROVIDER-1: ATECC synthetic transport and custody contract");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14C-PROVIDER-1: ATECC synthetic transport and custody contract");
		++failures;
	}

	if (qsctest_hwse050_run())
	{
		qsctest_print_line("PASS QSA-14C-PROVIDER-2: SE050 synthetic PKCS11 adapter");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14C-PROVIDER-2: SE050 synthetic PKCS11 adapter");
		++failures;
	}

	if (qsctest_hwpsa_run())
	{
		qsctest_print_line("PASS QSA-14C-PROVIDER-3: PSA synthetic provider contract");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14C-PROVIDER-3: PSA synthetic provider contract");
		++failures;
	}

	if (qsctest_hwplatform_run())
	{
		qsctest_print_line("PASS QSA-14C-PROVIDER-4: Platform provider abstraction");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14C-PROVIDER-4: Platform provider abstraction");
		++failures;
	}

#if defined(QSC_HARDWARE_NCRYPT_ENABLED)
	if (qsctest_hwncrypt_run())
	{
		qsctest_print_line("PASS QSA-14C-PROVIDER-5: NCrypt Windows API contracts; physical key case conditional");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14C-PROVIDER-5: NCrypt Windows API contracts; physical key case conditional");
		++failures;
	}
#endif

#if defined(QSC_HARDWARE_TPM_ENABLED)
	if (qsctest_hwtpm_run())
	{
		qsctest_print_line("PASS QSA-14C-PROVIDER-6: TPM API contracts; physical device case conditional");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14C-PROVIDER-6: TPM API contracts; physical device case conditional");
		++failures;
	}
#endif

#if defined(QSC_HARDWARE_TPM_ENABLED)
	if (qsctest_hwtpmquote_run())
	{
		qsctest_print_line("PASS QSA-14C-PROVIDER-7: TPM quote synthetic envelope verification");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14C-PROVIDER-7: TPM quote synthetic envelope verification");
		++failures;
	}
#endif

	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
