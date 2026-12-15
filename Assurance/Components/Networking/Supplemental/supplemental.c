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

/*! \file supplemental.c
 * \brief QSA-14B supplemental public-fixture contracts.
 */
#include "socketbase.h"
#if defined(QSC_SYSTEM_OS_POSIX)
#	include <sys/socket.h>
#	include <netinet/in.h>
#	include <arpa/inet.h>
#endif
#include "netutils.h"
#include "memutils.h"
#include "async.h"
#include <stdio.h>
#include "testutils.h"

/*! \brief Close an initialized fixture socket if it owns a descriptor.
 * \param sock Caller-owned fixture socket; invalidated by a successful close.
 * \return True if no live descriptor remains after the close attempt.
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
#if defined(QSC_SYSTEM_OS_POSIX)
/*! \brief Wake a live readiness loop from a joined worker.
 * \param context Caller-owned loop; must remain live until the worker joins.
 */
static void qsa_wake_task(void* context)
{
	(void)qsc_socket_event_loop_wake((qsc_socket_event_loop*)context);
}
#endif
/*! \brief IPv4 loopback bind, connect, accept, send, receive, timeout and close.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned resources; no interactive input.
 */
static bool qsa_loopback_test(void)
{
	qsc_socket listener = { 0 };
	qsc_socket client = { 0 };
	qsc_socket peer = { 0 };
	qsc_ipinfo_ipv4_address address;
	struct sockaddr_in local = { 0 };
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
	address = qsc_ipinfo_ipv4_address_loopback();
	length = (socklen_t)sizeof(local);
	pass = qsc_socket_create(&listener, qsc_socket_address_family_ipv4, qsc_socket_transport_stream, qsc_socket_protocol_tcp) == qsc_socket_exception_success;
	pass = pass && qsc_socket_bind_ipv4(&listener, &address, 0U) == qsc_socket_exception_success;
	pass = pass && getsockname(listener.connection, (struct sockaddr*)&local, &length) == 0;
	port = ntohs(local.sin_port);
	pass = pass && port != 0U && qsc_socket_listen(&listener, 1) == qsc_socket_exception_success;
	pass = pass && qsc_socket_create(&client, qsc_socket_address_family_ipv4, qsc_socket_transport_stream, qsc_socket_protocol_tcp) == qsc_socket_exception_success;
	pass = pass && qsc_socket_connect_ipv4(&client, &address, port) == qsc_socket_exception_success;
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

/*! \brief Public numeric conversion without external name resolution.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned resources; no interactive input.
 */
static bool qsa_netutils_test(void)
{
	return qsc_netutils_atoi("12345") == 12345U && qsc_netutils_atoi("0") == 0U;
}

#if defined(QSC_SYSTEM_OS_POSIX)
/*! \brief POSIX event readiness wake and timeout.
 * \return True if the specified checks pass; false otherwise.
 * \details Test-owned resources; no interactive input.
 */
static bool qsa_event_wakeup_test(void)
{
	qsc_socket_event_loop* loop;
	qsc_socket_event events[2U] = { 0 };
	int32_t count;
	bool pass;

	loop = qsc_socket_event_loop_create(4U);
	if (loop == NULL)
	{
		return false;
	}
	pass = qsc_socket_event_loop_wait(loop, events, 2U, 10) == 0;
	qsc_async_launch_thread(qsa_wake_task, loop);
	count = qsc_socket_event_loop_wait(loop, events, 2U, 1000);
	pass = pass && count == 1 && (events[0U].events & qsc_socket_event_wakeup) != 0U;
	qsc_socket_event_loop_destroy(loop);
	return pass;
}
#endif

/*! \brief Run named supplemental checks directly, without an interactive prompt.
 * \return Zero when all checks pass, one otherwise.
 */
int main(void)
{
	int failures;

	failures = 0;
	qsctest_print_line("QSA-14B supplemental qualification");

	if (qsa_loopback_test())
	{
		qsctest_print_line("PASS QSA-14B-S01: IPv4 loopback bind, connect, accept, send, receive, timeout and close");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14B-S01: IPv4 loopback bind, connect, accept, send, receive, timeout and close");
		++failures;
	}

	if (qsa_netutils_test())
	{
		qsctest_print_line("PASS QSA-14B-S02: Public numeric conversion without external name resolution");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14B-S02: Public numeric conversion without external name resolution");
		++failures;
	}

#if defined(QSC_SYSTEM_OS_POSIX)
	if (qsa_event_wakeup_test())
	{
		qsctest_print_line("PASS QSA-14B-S03: POSIX event readiness wake and timeout");
	}
	else
	{
		qsctest_print_line("FAIL QSA-14B-S03: POSIX event readiness wake and timeout");
		++failures;
	}
#else
	qsctest_print_line("NOT APPLICABLE: POSIX event loop; Windows IOCP requires separate qualification");
#endif

	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
