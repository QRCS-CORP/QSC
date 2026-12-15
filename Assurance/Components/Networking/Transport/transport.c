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

/*! \file transport.c
 * \brief Local IPv6 transport and descriptor-ownership supplemental checks.
 */
#include "socketbase.h"
#include "async.h"
#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <Ws2tcpip.h>
#elif defined(QSC_SYSTEM_OS_POSIX)
#	include <sys/socket.h>
#	include <netinet/in.h>
#	include <arpa/inet.h>
#endif
#include "testutils.h"
#include <stdio.h>

/*! \brief Close an initialized fixture socket when it owns a descriptor.
 * \param sock Caller-owned fixture socket.
 * \return True if no live descriptor remains after a successful close.
 */
static bool qsa_close_fixture(qsc_socket* sock)
{
	bool pass;

	pass = true;
	if (sock->connection != QSC_UNINITIALIZED_SOCKET)
	{
		pass = qsc_socket_close_socket(sock) == qsc_socket_exception_success;
	}
	return pass && sock->connection == QSC_UNINITIALIZED_SOCKET;
}

/*! \brief IPv6 loopback bind, connect, accept, I/O, timeout and cleanup.
 * \return True when the local fixture succeeds.
 */
static bool qsa_ipv6_loopback_test(void)
{
	qsc_socket listener = { 0 };
	qsc_socket client = { 0 };
	qsc_socket peer = { 0 };
	qsc_ipinfo_ipv6_address address;
	struct sockaddr_in6 local = { 0 };
	socklen_t length;
	const uint8_t input[8U] = { 0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U };
	uint8_t output[8U] = { 0U };
	size_t i;
	size_t received;
	uint16_t port;
	bool pass;

	qsc_socket_clear_socket(&listener);
	qsc_socket_clear_socket(&client);
	qsc_socket_clear_socket(&peer);
	if (!qsc_socket_start_sockets())
	{
		puts("socket subsystem initialization failed");
		return false;
	}
	address = qsc_ipinfo_ipv6_address_loopback();
	length = (socklen_t)sizeof(local);
	pass = qsc_socket_create(&listener, qsc_socket_address_family_ipv6, qsc_socket_transport_stream, qsc_socket_protocol_tcp) == qsc_socket_exception_success;
	pass = pass && qsc_socket_bind_ipv6(&listener, &address, 0U) == qsc_socket_exception_success;
	pass = pass && getsockname(listener.connection, (struct sockaddr*)&local, &length) == 0;
	port = ntohs(local.sin6_port);
	pass = pass && port != 0U && qsc_socket_listen(&listener, 1) == qsc_socket_exception_success;
	pass = pass && qsc_socket_create(&client, qsc_socket_address_family_ipv6, qsc_socket_transport_stream, qsc_socket_protocol_tcp) == qsc_socket_exception_success;
	pass = pass && qsc_socket_connect_ipv6(&client, &address, port) == qsc_socket_exception_success;
	pass = pass && qsc_socket_accept(&listener, &peer) == qsc_socket_exception_success;
	if (pass)
	{
		pass = qsc_socket_send_all(&client, input, sizeof(input), qsc_socket_send_flag_none) == sizeof(input);
		received = 0U;
		while (pass && received < sizeof(output))
		{
			i = qsc_socket_receive_timeout(&peer, output + received, sizeof(output) - received, qsc_socket_receive_flag_none, 1000);
			if (i == 0U || i > sizeof(output) - received)
			{
				pass = false;
			}
			else
			{
				received += i;
			}
		}
		for (i = 0U; i < sizeof(output); ++i)
		{
			pass = pass && output[i] == input[i];
		}
		pass = pass && qsc_socket_receive_timeout(&peer, output, sizeof(output), qsc_socket_receive_flag_none, 50) == 0U;
		(void)qsc_socket_shut_down(&client, qsc_socket_shut_down_flag_both);
	}
	if (!qsa_close_fixture(&peer))
	{
		pass = false;
	}
	if (!qsa_close_fixture(&client))
	{
		pass = false;
	}
	if (!qsa_close_fixture(&listener))
	{
		pass = false;
	}
	(void)qsc_socket_shut_down_sockets();
	return pass;
}


/*! \brief Verify that a failed listen retains ownership of the caller's socket.
 * \return True on a failed datagram listen followed by successful caller close.
 */
static bool qsa_borrowed_descriptor_test(void)
{
	qsc_socket sock = { 0 };
	socket_t descriptor;
	bool pass;

	qsc_socket_clear_socket(&sock);
	if (!qsc_socket_start_sockets())
	{
		return false;
	}
	pass = qsc_socket_create(&sock, qsc_socket_address_family_ipv4, qsc_socket_transport_datagram, qsc_socket_protocol_udp) == qsc_socket_exception_success;
	if (pass)
	{
		descriptor = sock.connection;
		pass = qsc_socket_listen(&sock, 1) != qsc_socket_exception_success && sock.connection == descriptor;
	}
	if (!qsa_close_fixture(&sock))
	{
		pass = false;
	}
	(void)qsc_socket_shut_down_sockets();
	return pass;
}

#if defined(QSC_SYSTEM_OS_WINDOWS)
/*! \brief Validate the Windows completion-port timeout, wake and idle destruction contracts.
 * \return True when a queued public wake is consumed and the idle port is released.
 */
static bool qsa_iocp_wakeup_test(void)
{
	qsc_socket_iocp* port;
	qsc_socket_iocp_result result = { 0 };
	bool pass;

	if (!qsc_socket_start_sockets())
	{
		return false;
	}
	port = qsc_socket_iocp_create(4U);
	pass = port != NULL;
	if (pass)
	{
		pass = qsc_socket_iocp_wait(port, &result, 10) == 0;
		pass = pass && qsc_socket_iocp_wake(port);
		pass = pass && qsc_socket_iocp_wait(port, &result, 1000) == 1 &&
			result.operation == qsc_socket_iocp_wakeup && result.connection == QSC_UNINITIALIZED_SOCKET;
		if (!qsc_socket_iocp_destroy(port))
		{
			pass = false;
		}
	}
	(void)qsc_socket_shut_down_sockets();
	return pass;
}
#endif

/*! \brief Execute the named local transport checks directly.
 * \return Zero when all applicable checks pass.
 */
int main(void)
{
	int failures;

	failures = 0;
	qsctest_print_line("QSA-14B supplemental IPv6 and ownership qualification");

	if (qsa_ipv6_loopback_test())
	{
		qsctest_print_line("PASS QSA-14B-TR01: IPv6 loopback transport");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14B-TR01: IPv6 loopback transport");
		++failures;
	}
	if (qsa_borrowed_descriptor_test())
	{
		qsctest_print_line("PASS QSA-14B-TR02: failed listen and caller-owned descriptor cleanup");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14B-TR02: failed listen and caller-owned descriptor cleanup");
		++failures;
	}
#if defined(QSC_SYSTEM_OS_WINDOWS)
	if (qsa_iocp_wakeup_test())
	{
		qsctest_print_line("PASS QSA-14B-TR03: IOCP idle timeout, wake and destroy");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14B-TR03: IOCP idle timeout, wake or destroy");
		++failures;
	}
#else
	qsctest_print_line("NOT APPLICABLE: Windows IOCP on this host");
#endif
	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
