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

#include "tlssocket.h"
#include "interop_profile.h"
#include "memutils.h"
#include <stdio.h>
#include <stdlib.h>

/*! \brief Runs a single certificate-authenticated TLS 1.3 server on loopback.
 *
 * \details Loads a disposable server certificate and matching private key from
 * runner-local files, accepts one independent OpenSSL client, and exchanges a
 * fixed public request and response under the selected profile.
 * \return [bool] True if the handshake, profile comparison, application exchange
 * and orderly TLS shutdown succeed.
 */
static bool qsa12_openssl_server_test(void)
{
	const qsc_tls_cipher_suite suite = QSA12_INTEROP_SUITE;
	const qsc_tls_named_group group = QSA12_INTEROP_GROUP;
	const qsc_tls_signature_scheme sig = QSA12_INTEROP_SIGNATURE;
	const uint8_t prefix[] = "GET /";
	const uint8_t response[] = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
	qsc_tls_socket_context context;
	qsc_tls_socket_options options;
	qsc_tls_socket_listener listener;
	qsc_tls_socket_connection connection;
	qsc_tls_socket_status status;
	const char* phase;
	uint8_t request[16384U];
	size_t received;
	size_t written;
	bool res;

	res = false;
	received = 0U;
	written = 0U;
	qsc_tls_socket_context_initialize(&context);
	qsc_tls_socket_listener_initialize(&listener);
	qsc_tls_socket_connection_initialize(&connection);
	qsc_tls_socket_options_initialize_default(&options);
	options.connect_timeout_ms = 10000U;
	options.handshake_timeout_ms = 10000U;
	options.receive_timeout_ms = 10000U;
	options.send_timeout_ms = 10000U;

	phase = "server interoperability policy";
	status = qsc_tls_socket_context_set_default_server_policy(&context);

	if (status == qsc_tls_socket_status_success)
	{
		phase = "cipher suite policy";
		status = qsc_tls_socket_context_set_cipher_suites(&context, &suite, 1U);
	}

	if (status == qsc_tls_socket_status_success)
	{
		phase = "group policy";
		status = qsc_tls_socket_context_set_named_groups(&context, &group, 1U);
	}

	if (status == qsc_tls_socket_status_success)
	{
		phase = "signature policy";
		status = qsc_tls_socket_context_set_signature_schemes(&context, &sig, 1U);
	}

	if (status == qsc_tls_socket_status_success)
	{
		phase = "socket options";
		status = qsc_tls_socket_context_set_socket_options(&context, &options);
	}

	if (status == qsc_tls_socket_status_success)
	{
		phase = "synthetic server identity";
		status = qsc_tls_socket_context_load_server_identity_files(&context, "server.pem", "server.key", sig);
	}

	if (status == qsc_tls_socket_status_success)
	{
		phase = "loopback listener";
		status = qsc_tls_socket_listener_bind(&listener, &context, "127.0.0.1", 24443U, qsc_socket_address_family_ipv4);
	}

	if (status == qsc_tls_socket_status_success)
	{
		puts("QSA12_LISTEN_READY");
		fflush(stdout);
		phase = "authenticated TLS handshake";
		status = qsc_tls_socket_listener_accept(&listener, &connection);
	}

	if (status == qsc_tls_socket_status_success)
	{
		if (qsc_tls_socket_is_handshake_complete(&connection) == true &&
			qsc_tls_socket_negotiated_cipher_suite(&connection) == suite &&
			qsc_tls_socket_negotiated_group(&connection) == group)
		{
			printf("Negotiated suite: 0x%04x; group: 0x%04x; signature: 0x%04x\n", (unsigned int)qsc_tls_socket_negotiated_cipher_suite(&connection), (unsigned int)qsc_tls_socket_negotiated_group(&connection), (unsigned int)qsc_tls_socket_negotiated_signature_scheme(&connection));
			phase = "encrypted public application request";
			status = qsc_tls_socket_receive(&connection, request, sizeof(request), &received);

			if (status == qsc_tls_socket_status_success && received >= sizeof(prefix) - 1U &&
				qsc_memutils_are_equal(request, prefix, sizeof(prefix) - 1U) == true)
			{
				phase = "encrypted public application response";
				status = qsc_tls_socket_send(&connection, response, sizeof(response) - 1U, &written);

				if (status == qsc_tls_socket_status_success && written == sizeof(response) - 1U)
				{
					phase = "orderly TLS shutdown";
					status = qsc_tls_socket_shutdown(&connection);
					res = (status == qsc_tls_socket_status_success);
				}
			}
		}
		else
		{
			phase = "negotiated profile comparison";
		}
	}

	if (res == false)
	{
		printf("FAIL: QSC/OpenSSL positive server interoperability (%s): %s; written=%zu; received=%zu\n", phase, qsc_tls_socket_status_string(status), written, received);
	}

	qsc_tls_socket_connection_dispose(&connection);
	qsc_tls_socket_listener_close(&listener);
	qsc_tls_socket_context_dispose(&context);

	return res;
}

/*! \brief Executes the positive server interoperability test without interactive input.
 *
 * \return [int] EXIT_SUCCESS for a passing test; EXIT_FAILURE otherwise.
 */
int main(void)
{
	int status;

	if (qsa12_openssl_server_test() == true)
	{
		puts("PASS: QSA-12-INTEROP-002 QSC server / OpenSSL client, TLS 1.3 authenticated handshake and application exchange.");
		status = EXIT_SUCCESS;
	}
	else
	{
		puts("FAIL: QSA-12-INTEROP-002 QSC server / OpenSSL client.");
		status = EXIT_FAILURE;
	}

	return status;
}
