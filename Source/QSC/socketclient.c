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

#include "socketclient.h"
#include "memutils.h"
#include "async.h"
#include "netutils.h"

/* \cond DOXYGEN_NO_DOCUMENT */

qsc_socket_address_families qsc_socket_client_address_family(const qsc_socket* sock)
{
	QSC_ASSERT(sock != NULL);

	qsc_socket_address_families res;

	res = qsc_socket_address_family_none;

	if (sock != NULL)
	{
		res = sock->address_family;
	}

	return res;
}

qsc_socket_protocols qsc_socket_client_socket_protocol(const qsc_socket* sock)
{
	QSC_ASSERT(sock != NULL);

	qsc_socket_protocols res;

	res = qsc_socket_protocol_none;

	if (sock != NULL)
	{
		res = sock->socket_protocol;
	}

	return res;
}

qsc_socket_transports qsc_socket_client_socket_transport(const qsc_socket* sock)
{
	QSC_ASSERT(sock != NULL);

	qsc_socket_transports res;

	res = qsc_socket_transport_none;

	if (sock != NULL)
	{
		res = sock->socket_transport;
	}

	return res;
}

/*! \brief Connect a fresh socket to a resolved host and service.
 * \param sock: Initialized, unconnected socket. Explicit IPv4/IPv6 selection is respected.
 * \param host: Remote hostname or numeric address.
 * \param service: Remote service or numeric port.
 * \return Socket status; failed attempts are closed before returning or trying another family.
 * \note Unspecified family tries IPv6 then IPv4. This is TCP fallback, not TLS authentication fallback.
 */
qsc_socket_exceptions qsc_socket_client_connect_host(qsc_socket* sock, const char* host, const char* service)
{
	qsc_socket_address_families family;
	qsc_socket_exceptions res;

	res = qsc_socket_invalid_input;

	if (sock != NULL && host != NULL && service != NULL && sock->connection == QSC_UNINITIALIZED_SOCKET)
	{
		family = sock->address_family;
		res = qsc_socket_exception_host_unreachable;

		if (family == qsc_socket_address_family_ipv6 || family == qsc_socket_address_family_none)
		{
			qsc_ipinfo_ipv6_info info = { 0U };

			qsc_netutils_get_ipv6_info(&info, host, service);

			if (info.port != 0U && qsc_ipinfo_ipv6_address_is_zeroed(&info.address) == false)
			{
				res = qsc_socket_client_connect_ipv6(sock, &info.address, info.port);
			}

			if (res != qsc_socket_exception_success)
			{
				(void)qsc_socket_close_socket(sock);
				sock->address_family = family;
			}
		}

		if (res != qsc_socket_exception_success && (family == qsc_socket_address_family_ipv4 || family == qsc_socket_address_family_none))
		{
			qsc_ipinfo_ipv4_info info = { 0U };

			qsc_netutils_get_ipv4_info(&info, host, service);

			if (info.port != 0U && qsc_ipinfo_ipv4_address_is_zeroed(&info.address) == false)
			{
				res = qsc_socket_client_connect_ipv4(sock, &info.address, info.port);
			}

			if (res != qsc_socket_exception_success)
			{
				(void)qsc_socket_close_socket(sock);
				sock->address_family = family;
			}
		}
	}

	return res;
}

qsc_socket_exceptions qsc_socket_client_connect_ipv4(qsc_socket* sock, const qsc_ipinfo_ipv4_address* address, uint16_t port)
{
	QSC_ASSERT(sock != NULL);
	QSC_ASSERT(address != NULL);

	qsc_socket_exceptions res;

	res = qsc_socket_invalid_input;

	if (sock != NULL && address != NULL)
	{
		res = qsc_socket_create(sock, qsc_socket_address_family_ipv4, qsc_socket_transport_stream, qsc_socket_protocol_tcp);

		if (res == qsc_socket_exception_success)
		{
			res = qsc_socket_connect_ipv4(sock, address, port);
		}
	}

	return res;
}

qsc_socket_exceptions qsc_socket_client_connect_ipv6(qsc_socket* sock, const qsc_ipinfo_ipv6_address* address, uint16_t port)
{
	QSC_ASSERT(sock != NULL);
	QSC_ASSERT(address != NULL);

	qsc_socket_exceptions res;

	res = qsc_socket_invalid_input;

	if (sock != NULL && address != NULL)
	{
		res = qsc_socket_create(sock, qsc_socket_address_family_ipv6, qsc_socket_transport_stream, qsc_socket_protocol_tcp);

		if (res == qsc_socket_exception_success)
		{
			res = qsc_socket_connect_ipv6(sock, address, port);
		}
	}

	return res;
}

void qsc_socket_client_initialize(qsc_socket* sock)
{
	QSC_ASSERT(sock != NULL);

	if (sock != NULL)
	{
		qsc_socket_start_sockets();

		sock->connection = QSC_UNINITIALIZED_SOCKET;
		qsc_memutils_clear(sock->address, sizeof(sock->address));
		sock->instance = 0U;
		sock->port = 0U;
		sock->address_family = qsc_socket_address_family_none;
		sock->connection_status = qsc_socket_state_none;
		sock->socket_protocol = qsc_socket_protocol_none;
		sock->socket_transport = qsc_socket_transport_none;
	}
}

size_t qsc_socket_client_receive(const qsc_socket* sock, uint8_t* output, size_t otplen, qsc_socket_receive_flags flag)
{
	QSC_ASSERT(sock != NULL);
	QSC_ASSERT(output != NULL);

	size_t res;

	res = 0U;

	if (sock != NULL && output != NULL)
	{
		res = qsc_socket_receive(sock, output, otplen, flag);
	}

	return res;
}

size_t qsc_socket_client_receive_from(qsc_socket* sock, char* address, size_t addlen, uint16_t port, uint8_t* output, size_t otplen, qsc_socket_receive_flags flag)
{
	QSC_ASSERT(sock != NULL);
	QSC_ASSERT(address != NULL);
	QSC_ASSERT(output != NULL);

	size_t res;

	res = 0U;

	if (sock != NULL && output != NULL)
	{
		res = qsc_socket_receive_from(sock, address, addlen, port, output, otplen, flag);
	}

	return res;
}

size_t qsc_socket_client_send(const qsc_socket* sock, const uint8_t* input, size_t inlen, qsc_socket_send_flags flag)
{
	QSC_ASSERT(sock != NULL);

	size_t res;

	res = 0U;

	if (sock != NULL)
	{
		res = qsc_socket_send(sock, input, inlen, flag);
	}

	return res;
}

size_t qsc_socket_client_send_to(const qsc_socket* sock, const uint8_t* input, size_t inlen, qsc_socket_send_flags flag)
{
	QSC_ASSERT(sock != NULL);
	QSC_ASSERT(input != NULL);

	size_t res;

	res = 0U;

	if (sock != NULL && input != NULL)
	{
		res = qsc_socket_send_to(sock, input, inlen, flag);
	}

	return res;
}

void qsc_socket_client_shut_down(qsc_socket* sock)
{
	QSC_ASSERT(sock != NULL);

	if (sock != NULL && sock->connection_status == qsc_socket_state_connected)
	{
		qsc_socket_shut_down(sock, qsc_socket_shut_down_flag_both);
		qsc_socket_close_socket(sock);
	}
}

/* \endcond DOXYGEN_NO_DOCUMENT */
