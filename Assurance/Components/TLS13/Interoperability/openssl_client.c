#include "tls_stage14_e2e_tests.h"
#include "../testutils.h"
#include "csp.h"
#include "tlsclient.h"
#include "tlsserver.h"
#include "tlscert.h"
#include "tlssignerdefault.h"
#include "memutils.h"
#include "eddsa.h"

static uint8_t qsctest_tls_stage14_server_pk[32U];
static uint8_t qsctest_tls_stage14_server_sk[64U];
static uint8_t qsctest_tls_stage14_server_cert_der[32U];

static bool qsctest_tls_stage14_validate_chain(const qsc_tls_certificate_view* chain, size_t chainlength, const qsc_tls_certificate_validation_context* context, void* state)
{
	(void)context;
	(void)state;

	return (chain != NULL) && (chainlength == 1U) && (chain[0].datalen == 32U);
}

static bool qsctest_tls_stage14_verify_cv(qsc_tls_signature_scheme scheme, const uint8_t* input, size_t inputlen, const uint8_t* signature, 
	size_t signaturelen, const qsc_tls_certificate_view* signer, void* state)
{
	qsc_tls_certificate_view view;
	(void)signer;
	(void)state;

	view.data = qsctest_tls_stage14_server_pk;
	view.datalen = sizeof(qsctest_tls_stage14_server_pk);

	return qsc_tls_signer_default_verify(scheme, input, inputlen, signature, signaturelen, &view, NULL);
}

static bool qsctest_tls_stage14_e2e_handshake(void)
{
	static const qsc_tls_cipher_suite c_suites[1U] = { qsc_tls_cipher_suite_tls_aes_128_gcm_sha256 };
	static const qsc_tls_named_group c_groups[1U] = { qsc_tls_group_x25519 };
	static const qsc_tls_signature_scheme c_sigs[1U] = { qsc_tls_sig_ed25519 };
	static const qsc_tls_cipher_suite s_suites[1U] = { qsc_tls_cipher_suite_tls_aes_128_gcm_sha256 };
	static const qsc_tls_named_group s_groups[1U] = { qsc_tls_group_x25519 };
	static const qsc_tls_signature_scheme s_sigs[1U] = { qsc_tls_sig_ed25519 };
	qsc_tls_signer_default_context signer_ctx = { 0 };
	qsc_tls_client_config ccfg = { 0 };
	qsc_tls_server_config scfg = { 0 };
	qsc_tls_client_state* cs;
	qsc_tls_server_state* ss;
	qsc_tls_status st = { 0 };
	uint8_t c2s_flight2[4096U] = { 0U };
	uint8_t c2s[4096U] = { 0U };
	uint8_t s2c[16384U] = { 0U };
	size_t s2c_len;
	size_t consumed;
	size_t c2s_len;
	size_t c2s_flight2_len;
	size_t s2c_off;
	bool res;

	cs = (qsc_tls_client_state*)qsc_memutils_malloc(sizeof(qsc_tls_client_state));
	ss = (qsc_tls_server_state*)qsc_memutils_malloc(sizeof(qsc_tls_server_state));
	res = (cs != NULL && ss != NULL);

	if (res == true)
	{
		qsc_memutils_clear(cs, sizeof(qsc_tls_client_state));
		qsc_memutils_clear(ss, sizeof(qsc_tls_server_state));
	}

	c2s_len = 0U;
	s2c_len = 0U;
	c2s_flight2_len = 0U;
	s2c_off = 0U;

	qsc_eddsa_generate_keypair(qsctest_tls_stage14_server_pk, qsctest_tls_stage14_server_sk, qsc_csp_generate);
	qsc_memutils_copy(qsctest_tls_stage14_server_cert_der, qsctest_tls_stage14_server_pk, sizeof(qsctest_tls_stage14_server_cert_der));

	qsc_memutils_clear(&ccfg, sizeof(ccfg));
	ccfg.ciphersuites = c_suites;
	ccfg.ciphersuitecount = 1U;
	ccfg.groups = c_groups;
	ccfg.groupcount = 1U;
	ccfg.sigschemes = c_sigs;
	ccfg.sigschemecount = 1U;
	ccfg.sigschemes = c_sigs;
	ccfg.sigschemecount = 1U;
	ccfg.hostname = "example.com";
	ccfg.certinterface.validatechain = qsctest_tls_stage14_validate_chain;
	ccfg.certinterface.verifycertificateverify = qsctest_tls_stage14_verify_cv;
	ccfg.certinterface.state = NULL;

	qsc_memutils_clear(&scfg, sizeof(scfg));
	scfg.ciphersuitepreference = s_suites;
	scfg.ciphersuitepreferencecount = 1U;
	scfg.groupspreference = s_groups;
	scfg.groupspreferencecount = 1U;
	scfg.sigschemepreference = s_sigs;
	scfg.sigschemepreferencecount = 1U;
	scfg.localcert.chain[0].data = qsctest_tls_stage14_server_cert_der;
	scfg.localcert.chain[0].datalen = sizeof(qsctest_tls_stage14_server_cert_der);
	scfg.localcert.chainlength = 1U;
	scfg.localcert.verifyscheme = qsc_tls_sig_ed25519;
	scfg.localcert.configured = true;

	signer_ctx.scheme = qsc_tls_sig_ed25519;
	signer_ctx.privatekey = qsctest_tls_stage14_server_sk;
	signer_ctx.privatekeylen = sizeof(qsctest_tls_stage14_server_sk);
	scfg.localcert.signcallback = qsc_tls_signer_default_sign;
	scfg.localcert.signstate = &signer_ctx;

	st = qsc_tls_client_initialize(cs, &ccfg);

	if (st != qsc_tls_status_success)
	{
		qsc_memutils_alloc_free(cs);
		qsc_memutils_alloc_free(ss);
		return false;
	}

	st = qsc_tls_server_initialize(ss, &scfg);

	if (st != qsc_tls_status_success)
	{
		qsc_tls_client_dispose(cs);
		qsc_memutils_alloc_free(cs);
		qsc_memutils_alloc_free(ss);
		return false;
	}

	st = qsc_tls_client_send_hello(cs, c2s, sizeof(c2s), &c2s_len);

	if (st != qsc_tls_status_success)
	{
		res = false;
	}

	consumed = 0U;

	if (res == true)
	{
		st = qsc_tls_server_process_record(ss, c2s, c2s_len, &consumed, s2c, sizeof(s2c), &s2c_len);

		if ((st != qsc_tls_status_success) || (consumed != c2s_len) || (s2c_len == 0U))
		{
			res = false;
		}
	}

	while ((res == true) && (s2c_off < s2c_len) && (cs->phase != qsc_tls_client_phase_established) && (cs->phase != qsc_tls_client_phase_failed))
	{
		size_t c;
		size_t w;

		c = 0U;
		w = 0U;
		st = qsc_tls_client_process_record(cs, s2c + s2c_off, s2c_len - s2c_off, &c, c2s_flight2, sizeof(c2s_flight2), &w);

		if (st != qsc_tls_status_success)
		{
			res = false;
			break;
		}

		s2c_off += c;

		if (w > 0U)
		{
			c2s_flight2_len = w;
		}
	}

	if ((res == true) && ((cs->phase != qsc_tls_client_phase_established) || (c2s_flight2_len == 0U)))
	{
		res = false;
	}

	consumed = 0U;

	if (res == true)
	{
		uint8_t junk[16U] = { 0 };
		size_t junk_out;

		junk_out = 0U;
		st = qsc_tls_server_process_record(ss, c2s_flight2, c2s_flight2_len, &consumed, junk, sizeof(junk), &junk_out);

		if ((st != qsc_tls_status_success) || (ss->phase != qsc_tls_server_phase_established))
		{
			res = false;
		}
	}

	if (res == true)
	{
		if (qsc_tls_client_get_negotiated_cipher_suite(cs) != qsc_tls_cipher_suite_tls_aes_128_gcm_sha256)
		{
			res = false;
		}
		if (qsc_tls_server_get_negotiated_cipher_suite(ss) != qsc_tls_cipher_suite_tls_aes_128_gcm_sha256)
		{
			res = false;
		}
	}

	qsc_tls_client_dispose(cs);
	qsc_tls_server_dispose(ss);
	qsc_memutils_alloc_free(cs);
	qsc_memutils_alloc_free(ss);

	return res;
}

bool qsctest_tls_stage14_tests(void)
{
	bool res;

	res = true;

	if (qsctest_tls_stage14_e2e_handshake() == true)
	{
		qsctest_print_line("[PASS] TLS Stage 14 end-to-end handshake test.");
	}
	else
	{
		qsctest_print_line("[FAIL] TLS Stage 14 end-to-end handshake test.");
		res = false;
	}

	return res;
}
*/

#include "tlssocket.h"
#include "ipinfo.h"
#include "memutils.h"
#include <stdio.h>
#include <stdlib.h>

/*! \brief Tests a certificate-authenticated TLS 1.3 connection to the runner-local OpenSSL peer.
 *
 * \details Uses a disposable trust anchor named root.pem, a fixed loopback address, a
 * standard cipher suite and group, and a public HTTP request. No external address is accepted.
 * \return [bool] True if authentication, negotiated suite and group, and receipt of the
 * expected public HTTP response prefix all succeed.
 */
static bool qsa12_openssl_client_test(void)
{
	const qsc_tls_cipher_suite suite = qsc_tls_cipher_suite_tls_aes_128_gcm_sha256;
	const qsc_tls_named_group group = qsc_tls_group_secp256r1;
	const qsc_tls_signature_scheme sig = qsc_tls_sig_ecdsa_secp256r1_sha256;
	const uint8_t request[] = "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
	const uint8_t prefix[] = "HTTP/";
	qsc_tls_socket_context context;
	qsc_tls_socket_connection connection;
	qsc_tls_socket_options options;
	qsc_ipinfo_ipv4_address address;
	qsc_tls_socket_status status;
	const char* phase;
	uint8_t response[16384U];
	size_t received;
	size_t written;
	bool res;

	res = false;
	written = 0U;
	received = 0U;
	qsc_tls_socket_context_initialize(&context);
	qsc_tls_socket_connection_initialize(&connection);
	qsc_tls_socket_options_initialize_default(&options);
	options.connect_timeout_ms = 10000U;
	options.handshake_timeout_ms = 10000U;
	options.receive_timeout_ms = 10000U;
	options.send_timeout_ms = 10000U;
	address = qsc_ipinfo_ipv4_address_loopback();

	phase = "client interoperability policy";
	status = qsc_tls_socket_context_set_default_client_policy(&context);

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
		phase = "socket timeouts";
		status = qsc_tls_socket_context_set_socket_options(&context, &options);
	}

	if (status == qsc_tls_socket_status_success)
	{
		phase = "synthetic CA trust anchor";
		status = qsc_tls_socket_context_load_trust_anchor_file(&context, "root.pem", true);
	}

	if (status == qsc_tls_socket_status_success)
	{
		phase = "authenticated loopback TLS handshake";
		status = qsc_tls_socket_client_connect_ipv4(&connection, &context, &address, 24443U, "localhost");
	}

	if (status == qsc_tls_socket_status_success)
	{
		if (qsc_tls_socket_is_handshake_complete(&connection) == true &&
			qsc_tls_socket_negotiated_cipher_suite(&connection) == suite &&
			qsc_tls_socket_negotiated_group(&connection) == group)
		{
			printf("Negotiated suite: 0x%04x; group: 0x%04x; signature: 0x%04x\n", (unsigned int)qsc_tls_socket_negotiated_cipher_suite(&connection), (unsigned int)qsc_tls_socket_negotiated_group(&connection), (unsigned int)qsc_tls_socket_negotiated_signature_scheme(&connection));
			phase = "encrypted public application request";
			status = qsc_tls_socket_send(&connection, request, sizeof(request) - 1U, &written);

			if (status == qsc_tls_socket_status_success && written == sizeof(request) - 1U)
			{
				phase = "encrypted public application response";
				status = qsc_tls_socket_receive(&connection, response, sizeof(response), &received);

				if (status == qsc_tls_socket_status_success && received >= sizeof(prefix) - 1U)
				{
					res = qsc_memutils_are_equal(response, prefix, sizeof(prefix) - 1U);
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
		printf("FAIL: QSC/OpenSSL positive interoperability (%s): %s; written=%zu; received=%zu\n", phase, qsc_tls_socket_status_string(status), written, received);
	}

	qsc_tls_socket_connection_dispose(&connection);
	qsc_tls_socket_context_dispose(&context);

	return res;
}

/*! \brief Executes the named positive interoperability test without interactive input.
 *
 * \return [int] EXIT_SUCCESS for a passing test; EXIT_FAILURE otherwise.
 */
int main(void)
{
	int status;

	if (qsa12_openssl_client_test() == true)
	{
		puts("PASS: QSA-12-INTEROP-001 QSC client / OpenSSL server, TLS 1.3 authenticated handshake and application exchange.");
		status = EXIT_SUCCESS;
	}
	else
	{
		puts("FAIL: QSA-12-INTEROP-001 QSC client / OpenSSL server.");
		status = EXIT_FAILURE;
	}

	return status;
}
