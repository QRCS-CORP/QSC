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

/*! \file x509_stage6_sphincsplus_tests.c
 * \brief SLH-DSA X.509 interoperability, ownership and capacity qualification.
 */

#include "x509_stage6_slhdsa_tests.h"
#include "../testutils.h"
#include "acp.h"
#include "encoding.h"
#include "fileutils.h"
#include "folderutils.h"
#include "intutils.h"
#include <stdio.h>
#include <stdlib.h>

#if !defined(QSC_SYSTEM_OS_WINDOWS)
#	include <sys/stat.h>
#endif
#include "x509wrap.h"
#include "memutils.h"
#include "oid.h"
#include "sphincsplus.h"
#include "x509cert.h"
#include "x509certwrite.h"
#include "x509crl.h"
#include "x509crlwrite.h"
#include "x509csr.h"
#include "x509key.h"
#include "x509keywrite.h"
#include "x509pem.h"
#include "x509sig.h"
#include "x509sigver.h"
#include "x509spki.h"
#include "x509write.h"
#include "x509verify.h"

/*! \brief Heap-owned workspace for one independent SLH-DSA profile.
 * \note Used sequentially by the test harness; released before the next profile.
 */
typedef struct stage6_test_context
{
	const char* profile; /*!< Borrowed immutable profile name. */
	char directory[QSC_SYSTEM_MAX_PATH]; /*!< Directory created exclusively for this profile run. */
	char pempath[QSC_SYSTEM_MAX_PATH]; /*!< Reusable path for the temporary public PEM fixture. */
	uint8_t der[2U][QSC_X509_CERTIFICATE_WRITE_MAX]; /*!< DER backing for leaf and CA. */
	qsc_x509_certificate certs[2U]; /*!< Decoded leaf and CA. */
	qsc_x509_private_key keys[2U]; /*!< Decoded public test-only private keys. */
	qsc_x509_certificate certificate; /*!< Certificate decode and PEM scratch. */
	qsc_x509_csr csr; /*!< CSR fixture and output. */
	qsc_x509_crl crl; /*!< CRL output. */
	qsc_x509_certificate_builder certbuilder; /*!< Certificate building state. */
	qsc_x509_crl_builder crlbuilder; /*!< CRL building state. */
	qsc_x509_trust_anchor anchor; /*!< Independent configured trust anchor. */
	uint8_t output[QSC_X509_CERTIFICATE_WRITE_MAX]; /*!< DER output scratch. */
	char pem[QSC_X509_PEM_TEXT_MAX]; /*!< PEM encoding and decoding scratch. */
	qsc_x509_verify_state state; /*!< Verification context. */
	size_t failures; /*!< Number of assertions failed. */
} stage6_test_context;

/*! \brief Report an individual assertion with its profile and behavior.
 * \param ctx: Caller-owned profile context.
 * \param name: Diagnostic describing the expected behavior.
 * \param res: True when the assertion succeeded.
 */
static void stage6_report(stage6_test_context* ctx, const char* name, bool res)
{
	qsctest_print_safe(res ? "[PASS] " : "[FAIL] ");
	qsctest_print_safe(ctx->profile);
	qsctest_print_safe(": ");
	qsctest_print_line(name);

	if (res == false)
	{
		++ctx->failures;
	}
}

/*! \brief Read an exact-length bounded file.
 * \param path: Input filename.
 * \param output: Caller-owned output.
 * \param capacity: Maximum input length.
 * \return Length on success, or zero on failure.
 */
static size_t test_read(const char* path, uint8_t* output, size_t capacity)
{
	size_t len;

	len = qsc_fileutils_get_size(path);

	if (len == 0U || len > capacity || qsc_fileutils_copy_file_to_stream(path, (char*)output, len) != len)
	{
		len = 0U;
	}

	return len;
}

/*! \brief Load a signer certificate and its PKCS #8 key.
 * \param ctx: Caller-owned profile context.
 * \param certpath: Certificate in DER form.
 * \param keypath: Unencrypted test-only PKCS #8 DER.
 * \param index: Fixture slot (0 leaf, 1 issuer).
 * \return True when the certificate and private key decode successfully.
 */
static bool test_load(stage6_test_context* ctx, const char* certpath, const char* keypath, size_t index)
{
	uint8_t keyder[512U] = { 0U };
	size_t len;
	bool res;

	len = test_read(certpath, ctx->der[index], sizeof(ctx->der[index]));
	res = len != 0U && qsc_x509_certificate_decode_der(ctx->der[index], len, &ctx->certs[index]) == QSC_ASN1_STATUS_SUCCESS;

	if (res == false)
	{
		qsctest_print_safe("[FAIL] Certificate fixture: ");
		qsctest_print_line(certpath);
	}

	len = test_read(keypath, keyder, sizeof(keyder));
	if (len == 0U || qsc_x509_private_key_decode_pkcs8_der(keyder, len, &ctx->keys[index]) != QSC_ASN1_STATUS_SUCCESS)
	{
		qsctest_print_safe("[FAIL] Private key fixture: ");
		qsctest_print_line(keypath);
		res = false;
	}
	qsc_memutils_secure_erase(keyder, sizeof(keyder));

	return res;
}

/*! \brief Sign exact X.509 DER bytes with the selected test key and pure SLH-DSA.
 * \param algorithm: Selected pure SHAKE SLH-DSA signature algorithm.
 * \param data: Original signed DER bytes.
 * \param datalen: Signed byte length.
 * \param signature: Caller-owned signature output.
 * \param siglen: In: capacity, out: exact detached signature length.
 * \param context: Borrowed decoded test private key.
 * \return Success only when the matching parameter set signs successfully.
 */
static qsc_asn1_status test_sign(qsc_x509_signature_algorithm algorithm, const uint8_t* data, size_t datalen,
	uint8_t* signature, size_t* siglen, void* context)
{
	const qsc_x509_private_key* key;
	size_t expected;
	bool res;

	key = (const qsc_x509_private_key*)context;
	expected = qsc_x509_signature_expected_size(algorithm, QSC_X509_NAMED_CURVE_NONE);
	res = false;

	if (key != NULL && key->algorithm.signature == algorithm && *siglen >= expected && expected != 0U)
	{
		switch (algorithm)
		{
			case QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128S:
			{
				res = qsc_sphincsplus_shake128s_sign_detached(signature, siglen, data, datalen, NULL, 0U, key->privatekey, qsc_acp_generate);
				break;
			}
			case QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128F:
			{
				res = qsc_sphincsplus_shake128f_sign_detached(signature, siglen, data, datalen, NULL, 0U, key->privatekey, qsc_acp_generate);
				break;
			}
			case QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_192S:
			{
				res = qsc_sphincsplus_shake192s_sign_detached(signature, siglen, data, datalen, NULL, 0U, key->privatekey, qsc_acp_generate);
				break;
			}
			case QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_192F:
			{
				res = qsc_sphincsplus_shake192f_sign_detached(signature, siglen, data, datalen, NULL, 0U, key->privatekey, qsc_acp_generate);
				break;
			}
			case QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256S:
			{
				res = qsc_sphincsplus_shake256s_sign_detached(signature, siglen, data, datalen, NULL, 0U, key->privatekey, qsc_acp_generate);
				break;
			}
			case QSC_X509_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256F:
			{
				res = qsc_sphincsplus_shake256f_sign_detached(signature, siglen, data, datalen, NULL, 0U, key->privatekey, qsc_acp_generate);
				break;
			}
			default:
			{
				break;
			}
		}
	}

	return res && *siglen == expected ? QSC_ASN1_STATUS_SUCCESS : QSC_ASN1_STATUS_FAILURE;
}

/*! \brief Return a deliberately short signature while claiming signing success.
 * \param algorithm: Requested signing algorithm (unused).
 * \param data: Borrowed signed bytes (unused).
 * \param datalen: Signed byte count (unused).
 * \param signature: Caller-owned output with at least one byte of capacity.
 * \param siglen: In: output capacity, out: deliberately incorrect signature length.
 * \param context: Optional caller-owned flag set to true upon invocation.
 * \return Success with one output octet, or buffer-too-small on zero capacity.
 */
static qsc_asn1_status test_short_sign(qsc_x509_signature_algorithm algorithm, const uint8_t* data, size_t datalen,
	uint8_t* signature, size_t* siglen, void* context)
{
	(void)algorithm;
	(void)data;
	(void)datalen;
	if (context != NULL)
	{
		*(bool*)context = true;
	}

	if (*siglen == 0U)
	{
		return QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
	}

	signature[0U] = 0U;
	*siglen = 1U;

	return QSC_ASN1_STATUS_SUCCESS;
}

/*! \brief Verify independent certificate signatures, exact lengths and key correspondence.
 * \param ctx: Caller-owned profile context.
 */
static void test_external_certificates(stage6_test_context* ctx)
{
	stage6_report(ctx, "Independent SLH-DSA CA self-signature", qsc_x509_qsc_signature_verify(&ctx->certs[1U], &ctx->certs[1U], &ctx->state));
	stage6_report(ctx, "Independent SLH-DSA leaf signature", qsc_x509_qsc_signature_verify(&ctx->certs[0U], &ctx->certs[1U], &ctx->state));
	stage6_report(ctx, "Leaf PKCS #8 key corresponds to certificate", qsc_x509_certificate_key_match(&ctx->certs[0U], &ctx->keys[0U]));
	stage6_report(ctx, "Reject unrelated SLH-DSA key", !qsc_x509_certificate_key_match(&ctx->certs[0U], &ctx->keys[1U]));
	ctx->der[0U][ctx->certs[0U].derlen - 1U] ^= 1U;
	stage6_report(ctx, "Reject corrupted leaf signature", !qsc_x509_qsc_signature_verify(&ctx->certs[0U], &ctx->certs[1U], &ctx->state));
	ctx->der[0U][ctx->certs[0U].derlen - 1U] ^= 1U;
	stage6_report(ctx, "Reject wrong issuer public key", !qsc_x509_qsc_signature_verify(&ctx->certs[0U], &ctx->certs[0U], &ctx->state));
	stage6_report(ctx, "Reject truncated signature", ctx->certs[0U].signaturelen > 0U &&
		!qsc_x509_qsc_verify_signed_data(ctx->certs[0U].tbsdata, ctx->certs[0U].tbsdatalen,
		ctx->certs[0U].signature, ctx->certs[0U].signaturelen - 1U, 0U, ctx->certs[0U].signaturealgorithm.signature,
		&ctx->certs[1U].subjectpublickeyinfo, &ctx->state));
	stage6_report(ctx, "Reject nonzero signature unused bits", !qsc_x509_qsc_verify_signed_data(ctx->certs[0U].tbsdata, ctx->certs[0U].tbsdatalen,
		ctx->certs[0U].signature, ctx->certs[0U].signaturelen, 1U, ctx->certs[0U].signaturealgorithm.signature,
		&ctx->certs[1U].subjectpublickeyinfo, &ctx->state));
}

/*! \brief Test unsigned size arithmetic and fixed-length output preflight without invoking a signing provider.
 * \param ctx: Caller-owned decoded fixtures, diagnostic output and work buffers.
 */
static void test_storage_bounds(stage6_test_context* ctx)
{
	const qsc_x509_certificate* cert = &ctx->certs[0U];
	qsc_x509_algorithm_identifier algorithm = { 0 };
	bool invoked = false;
	size_t required = 0U;
	size_t length;
	qsc_asn1_status status;

	status = qsc_x509_write_signed_object(&cert->signaturealgorithm, cert->tbsdata, cert->tbsdatalen,
		test_short_sign, &invoked, NULL, &required);
	stage6_report(ctx, "Fixed signature query returns exact certificate size", invoked == false && status == QSC_ASN1_STATUS_BUFFER_TOO_SMALL && required == cert->derlen);
	length = cert->derlen - 1U;
	status = qsc_x509_write_signed_object(&cert->signaturealgorithm, cert->tbsdata, cert->tbsdatalen,
		test_short_sign, &invoked, ctx->output, &length);
	stage6_report(ctx, "One-byte-short writer rejects before provider invocation", invoked == false && status == QSC_ASN1_STATUS_BUFFER_TOO_SMALL && length == cert->derlen);
	length = cert->derlen;
	status = qsc_x509_write_signed_value(&cert->signaturealgorithm, cert->tbsdata, cert->tbsdatalen,
		cert->signature, cert->signaturelen, 0U, ctx->output, &length);
	stage6_report(ctx, "Exact output reconstructs the independent DER byte for byte", status == QSC_ASN1_STATUS_SUCCESS &&
		length == cert->derlen && qsc_memutils_are_equal(ctx->output, cert->der, length));
	length = sizeof(ctx->output);
	stage6_report(ctx, "Reject overflowing BIT STRING length", qsc_x509_write_bit_string(ctx->output, SIZE_MAX, 0U,
		ctx->output, &length) == QSC_ASN1_STATUS_OUT_OF_RANGE);
	stage6_report(ctx, "Reject overflowing ML-DSA verification workspace", qsc_x509_verification_workspace_size(
		QSC_X509_SIGNATURE_ALGORITHM_ML_DSA_87, QSC_X509_NAMED_CURVE_NONE, SIZE_MAX) == SIZE_MAX);
	stage6_report(ctx, "Detached SLH-DSA needs zero external scratch", qsc_x509_verification_workspace_size(
		cert->signaturealgorithm.signature, QSC_X509_NAMED_CURVE_NONE, cert->tbsdatalen) == 0U);

	algorithm.signature = QSC_X509_SIGNATURE_ALGORITHM_ECDSA_SHA256;
	length = sizeof(ctx->pem);
	status = qsc_x509_write_signed_object(&algorithm, ctx->output, sizeof(ctx->output), test_short_sign, &invoked,
		(uint8_t*)ctx->pem, &length);
	stage6_report(ctx, "Variable-length signing rejects an unsigned body filling the entire object limit",
		status == QSC_ASN1_STATUS_OUT_OF_RANGE && invoked == false);
}

/*! \brief Test generic construction and validation of SLH-DSA identifiers and keys.
 * \param ctx: Caller-owned profile context.
 */
static void test_spki(stage6_test_context* ctx)
{
	qsc_x509_subject_public_key_info spki = { 0 };
	qsc_x509_subject_public_key_info decoded = { 0 };
	qsc_encoding_ber_element* element;
	qsc_x509_algorithm_identifier alg;
	const qsc_x509_subject_public_key_info* original;
	size_t consumed;
	size_t len;
	bool res;

	original = &ctx->certs[0U].subjectpublickeyinfo;
	len = sizeof(ctx->output);
	res = qsc_x509_spki_initialize_slh_dsa(&spki, original->algorithm.pqcparameter,
		original->publickey, original->publickeylen) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_write_spki(&spki, ctx->output, &len) == QSC_ASN1_STATUS_SUCCESS;
	element = NULL;
	consumed = 0U;

	if (res == true)
	{
		element = qsc_encoding_der_decode_element(ctx->output, len, &consumed);
		res = element != NULL && consumed == len &&
			qsc_x509_subject_public_key_info_decode(element, &decoded) == QSC_ASN1_STATUS_SUCCESS &&
			decoded.algorithm.oid == original->algorithm.oid &&
			decoded.algorithm.pqcparameter == original->algorithm.pqcparameter &&
			decoded.publickeylen == original->publickeylen &&
			qsc_memutils_are_equal(decoded.publickey, original->publickey, decoded.publickeylen);
	}

	if (element != NULL)
	{
		qsc_encoding_ber_free_element(element);
	}

	stage6_report(ctx, "Construct, DER encode and decode exact SLH-DSA SPKI", res);
	stage6_report(ctx, "Reject invalid SPKI public key length", original->publickeylen > 0U &&
		qsc_x509_spki_initialize_slh_dsa(&spki, original->algorithm.pqcparameter,
		original->publickey, original->publickeylen - 1U) != QSC_ASN1_STATUS_SUCCESS);
	alg = original->algorithm;
	alg.parameters_present = true;
	alg.parameters_null = true;
	stage6_report(ctx, "Reject forbidden NULL AlgorithmIdentifier parameters", qsc_x509_algorithm_identifier_validate(&alg) != QSC_ASN1_STATUS_SUCCESS);
	alg = original->algorithm;
	alg.pqcparameter = QSC_X509_PQC_PARAMETER_SET_ML_DSA_44;
	stage6_report(ctx, "Reject inconsistent OID and PQ parameter set", qsc_x509_algorithm_identifier_validate(&alg) != QSC_ASN1_STATUS_SUCCESS);
	alg = original->algorithm;
	(void)qsc_oid_to_asn1(QSC_OID_ID_ML_DSA_44, &alg.algorithm_oid);
	stage6_report(ctx, "Reject inconsistent encoded OID", qsc_x509_algorithm_identifier_validate(&alg) != QSC_ASN1_STATUS_SUCCESS);
	stage6_report(ctx, "Reject ML-DSA signature algorithm on SLH-DSA key",
		!qsc_x509_signature_algorithm_matches_spki(QSC_X509_SIGNATURE_ALGORITHM_ML_DSA_44, original));
}

/*! \brief Validate the independently issued path at a time inside fixture validity.
 * \param ctx: Caller-owned profile context.
 */
static void test_chain(stage6_test_context* ctx)
{
	qsc_x509_chain chain = { 0 };
	qsc_x509_store store = { 0 };
	qsc_x509_verify_options options = { 0 };
	qsc_x509_verify_status status;
	qsc_asn1_time now;

	ctx->anchor.certificate = ctx->certs[1U];
	ctx->anchor.selfsigned = true;
	chain.certificates = ctx->certs;
	chain.count = 2U;
	store.anchors = &ctx->anchor;
	store.count = 1U;
	now = ctx->certs[0U].validity.notbefore;
	qsc_x509_verify_options_initialize(&options);
	options.rejectunsupportedcriticalextensions = true;
	status = qsc_x509_chain_verify_ex(&chain, &store, &now, qsc_x509_qsc_signature_verify, &ctx->state, &options);
	stage6_report(ctx, "Validate independent leaf/CA chain at fixture validity", status == QSC_X509_VERIFY_STATUS_SUCCESS);

	ctx->der[0U][ctx->certs[0U].derlen - 1U] ^= 1U;
	status = qsc_x509_chain_verify_ex(&chain, &store, &now, qsc_x509_qsc_signature_verify, &ctx->state, &options);
	ctx->der[0U][ctx->certs[0U].derlen - 1U] ^= 1U;
	stage6_report(ctx, "Reject chain with corrupted leaf signature", status != QSC_X509_VERIFY_STATUS_SUCCESS);
}

/*! \brief Check exact identifiers and lengths against independent profile expectations.
 * \param ctx: Caller-owned profile context.
 * \param oid: Expected RFC 9909 OID registry identifier.
 * \param pubsize: Expected raw public key length.
 * \param sigsize: Expected raw detached signature length.
 */
static void test_profile(stage6_test_context* ctx, qsc_oid_id oid, size_t pubsize, size_t sigsize)
{
	const qsc_x509_certificate* leaf;

	leaf = &ctx->certs[0U];
	stage6_report(ctx, "RFC 9909 identifier, key and signature lengths",
		leaf->signaturealgorithm.oid == oid && leaf->subjectpublickeyinfo.algorithm.oid == oid &&
		leaf->subjectpublickeyinfo.algorithm.publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_SLH_DSA &&
		!leaf->signaturealgorithm.parameters_present && !leaf->subjectpublickeyinfo.algorithm.parameters_present &&
		leaf->subjectpublickeyinfo.publickeylen == pubsize && leaf->signaturelen == sigsize &&
		leaf->signatureunusedbits == 0U && ctx->keys[0U].privatekeylen == (2U * pubsize) &&
		ctx->keys[0U].publickeylen == pubsize &&
		qsc_x509_signature_algorithm_is_slh_dsa(leaf->signaturealgorithm.signature) &&
		qsc_x509_signature_expected_size(leaf->signaturealgorithm.signature, QSC_X509_NAMED_CURVE_NONE) == sigsize);
}

/*! \brief Exercise raw private-key roundtrips and optional public-key consistency.
 * \param ctx: Caller-owned profile context.
 */
static void test_key_roundtrip(stage6_test_context* ctx)
{
	qsc_x509_private_key key = { 0 };
	size_t len;
	bool res;

	len = sizeof(ctx->output);
	stage6_report(ctx, "PKCS #8 raw private key without optional public key roundtrip",
		qsc_x509_private_key_encode_pkcs8_der(&ctx->keys[0U], false, ctx->output, &len) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_private_key_decode_pkcs8_der(ctx->output, len, &key) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_certificate_key_match(&ctx->certs[0U], &key) &&
		key.privatekeylen == ctx->keys[0U].privatekeylen &&
		qsc_memutils_are_equal(key.privatekey, ctx->keys[0U].privatekey, key.privatekeylen));
	len = sizeof(ctx->output);
	res = qsc_x509_private_key_encode_pkcs8_der(&ctx->keys[0U], true, ctx->output, &len) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_private_key_decode_pkcs8_der(ctx->output, len, &key) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_certificate_key_match(&ctx->certs[0U], &key) &&
		key.privatekeylen == ctx->keys[0U].privatekeylen &&
		qsc_memutils_are_equal(key.privatekey, ctx->keys[0U].privatekey, key.privatekeylen);
	stage6_report(ctx, "PKCS #8 with optional public key roundtrip", res);

	if (res == true && len > 0U && len <= sizeof(ctx->output))
	{
		ctx->output[len - 1U] ^= 1U;
		stage6_report(ctx, "Reject mismatched optional public key during PKCS #8 decode",
			qsc_x509_private_key_decode_pkcs8_der(ctx->output, len, &key) != QSC_ASN1_STATUS_SUCCESS);
	}
	else
	{
		stage6_report(ctx, "Reject mismatched optional public key during PKCS #8 decode", false);
	}

	key = ctx->keys[0U];
	if (key.privatekeylen != 0U)
	{
		--key.privatekeylen;
		len = sizeof(ctx->output);
		stage6_report(ctx, "Reject truncated SLH-DSA private key",
			qsc_x509_private_key_encode_pkcs8_der(&key, false, ctx->output, &len) != QSC_ASN1_STATUS_SUCCESS);
	}
	else
	{
		stage6_report(ctx, "Reject truncated SLH-DSA private key", false);
	}
	key = ctx->keys[0U];
	key.publickey[0U] ^= 1U;
	len = sizeof(ctx->output);
	stage6_report(ctx, "Reject inconsistent encoded public key", qsc_x509_private_key_encode_pkcs8_der(&key, true, ctx->output, &len) != QSC_ASN1_STATUS_SUCCESS);
	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(ctx->output, sizeof(ctx->output));
}

/*! \brief Test PEM roundtrip for independently generated large SLH-DSA certificate.
 * \param ctx: Caller-owned profile context.
 */
static void test_pem_roundtrip(stage6_test_context* ctx)
{
	size_t len;

	len = sizeof(ctx->pem);
	stage6_report(ctx, "SLH-DSA certificate DER to PEM and back", qsc_x509_certificate_encode_pem(ctx->certs[0U].der, ctx->certs[0U].derlen,
		ctx->pem, &len) == QSC_ASN1_STATUS_SUCCESS && qsc_x509_certificate_decode_pem(ctx->pem, len, &ctx->certificate) == QSC_ASN1_STATUS_SUCCESS &&
		ctx->certificate.derlen == ctx->certs[0U].derlen &&
		qsc_memutils_are_equal(ctx->certificate.der, ctx->certs[0U].der, ctx->certificate.derlen) &&
		qsc_x509_qsc_signature_verify(&ctx->certificate, &ctx->certs[1U], &ctx->state));
	qsc_x509_certificate_free(&ctx->certificate);

	len = 16U;
	stage6_report(ctx, "Reject undersized PEM output capacity",
		qsc_x509_certificate_encode_pem(ctx->certs[0U].der, ctx->certs[0U].derlen,
			ctx->pem, &len) != QSC_ASN1_STATUS_SUCCESS);
}

/*! \brief Build a fresh CA-signed subject certificate and independently verify it.
 * \param ctx: Caller-owned profile context.
 */
static void test_certificate_writer(stage6_test_context* ctx)
{
	size_t len;
	bool res;

	qsc_x509_certificate_builder_initialize(&ctx->certbuilder);
	len = sizeof(ctx->output);
	res = qsc_x509_certificate_builder_set_serial(&ctx->certbuilder, ctx->certs[0U].serialnumber, ctx->certs[0U].serialnumberlen) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_certificate_builder_set_subject(&ctx->certbuilder, &ctx->certs[0U].subject) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_certificate_builder_set_issuer(&ctx->certbuilder, &ctx->certs[1U].subject) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_certificate_builder_set_validity(&ctx->certbuilder, &ctx->certs[0U].validity) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_certificate_builder_set_spki(&ctx->certbuilder, &ctx->certs[0U].subjectpublickeyinfo) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_certificate_builder_set_signature_algorithm(&ctx->certbuilder, &ctx->keys[1U].algorithm) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_certificate_builder_set_basic_constraints(&ctx->certbuilder, &ctx->certs[0U].extensions.basicconstraints) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_certificate_builder_set_key_usage(&ctx->certbuilder, &ctx->certs[0U].extensions.keyusage) == QSC_ASN1_STATUS_SUCCESS;
	stage6_report(ctx, "Reject short signature callback in certificate writer", res &&
		qsc_x509_certificate_builder_sign(&ctx->certbuilder, test_short_sign, NULL, ctx->output, &len) == QSC_ASN1_STATUS_OUT_OF_RANGE);
	len = sizeof(ctx->output);
	res = res && qsc_x509_certificate_builder_sign(&ctx->certbuilder, test_sign, &ctx->keys[1U], ctx->output, &len) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_certificate_decode_der(ctx->output, len, &ctx->certificate) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_qsc_signature_verify(&ctx->certificate, &ctx->certs[1U], &ctx->state);
	stage6_report(ctx, "Build, sign, decode and verify SLH-DSA certificate", res);
	qsc_x509_certificate_clear(&ctx->certificate);
}

/*! \brief Validate an external CSR and construct a new independently verifiable request.
 * \param ctx: Caller-owned profile context.
 * \param inputpath: Independent PEM CSR.
 */
static void test_csr_writer(stage6_test_context* ctx, const char* inputpath)
{
	size_t len;
	size_t pemlen;
	bool res;

	len = test_read(inputpath, (uint8_t*)ctx->pem, sizeof(ctx->pem));
	stage6_report(ctx, "Independent SLH-DSA CSR decode and issuance validation", len != 0U &&
		qsc_x509_csr_decode_pem(&ctx->csr, ctx->pem, len) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_cert_issuance_validate_csr(&ctx->csr) == QSC_ASN1_STATUS_SUCCESS);
	qsc_x509_csr_clear(&ctx->csr);
	qsc_x509_csr_initialize(&ctx->csr);
	len = sizeof(ctx->output);
	res = qsc_x509_csr_set_subject(&ctx->csr, &ctx->certs[0U].subject) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_csr_set_spki(&ctx->csr, &ctx->certs[0U].subjectpublickeyinfo) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_csr_set_signature_algorithm(&ctx->csr, &ctx->keys[0U].algorithm) == QSC_ASN1_STATUS_SUCCESS;
	stage6_report(ctx, "Reject short signature callback in CSR writer", res &&
		qsc_x509_csr_encode_der(&ctx->csr, test_short_sign, NULL, ctx->output, &len) == QSC_ASN1_STATUS_OUT_OF_RANGE);
	len = sizeof(ctx->output);
	res = res && qsc_x509_csr_encode_der(&ctx->csr, test_sign, &ctx->keys[0U], ctx->output, &len) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_csr_decode_der(&ctx->csr, ctx->output, len) == QSC_ASN1_STATUS_SUCCESS && qsc_x509_csr_verify(&ctx->csr);
	stage6_report(ctx, "Build, sign, decode and verify SLH-DSA CSR", res);

	if (res == true && ctx->csr.signaturelen != 0U)
	{
		const uint8_t* saved = ctx->csr.signature;
		uint8_t* altered = (uint8_t*)ctx->pem;
		qsc_memutils_copy(altered, saved, ctx->csr.signaturelen);
		altered[0U] ^= 1U;
		ctx->csr.signature = altered;
		stage6_report(ctx, "Reject tampered SLH-DSA CSR", !qsc_x509_csr_verify(&ctx->csr));
		ctx->csr.signature = saved;
	}
	else
	{
		stage6_report(ctx, "Reject tampered SLH-DSA CSR", false);
	}

	pemlen = sizeof(ctx->pem);
	res = res && qsc_x509_csr_encode_pem(ctx->output, len, ctx->pem, &pemlen) == QSC_ASN1_STATUS_SUCCESS;
	qsc_x509_csr_clear(&ctx->csr);
	stage6_report(ctx, "Generated SLH-DSA CSR DER to PEM and back", res &&
		qsc_x509_csr_decode_pem(&ctx->csr, ctx->pem, pemlen) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_csr_verify(&ctx->csr));

	qsc_x509_csr_clear(&ctx->csr);
}

/*!
 * \brief Reserve a fresh test directory and a path for sequential PEM file operations.
 * \param ctx: Profile context that receives the directory and file paths.
 * \return True if both paths fit and this run created the directory. The caller removes it after testing.
 */
static bool stage6_create_directory(stage6_test_context* ctx)
{
	uint8_t nonce[8U];
	char suffix[2U * sizeof(nonce) + 1U] = { 0 };
	int length;
#if defined(QSC_SYSTEM_OS_WINDOWS)
	char root[QSC_SYSTEM_MAX_PATH];
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_app_data, root);
#else
	const char* root = getenv("TMPDIR");

	if (root == NULL || root[0U] == '\0')
	{
		root = "/tmp";
	}
#endif

	if (root[0U] == '\0' || qsc_acp_generate(nonce, sizeof(nonce)) == false)
	{
		return false;
	}

	qsc_intutils_bin_to_hex(nonce, suffix, sizeof(nonce));
	length = snprintf(ctx->directory, sizeof(ctx->directory), "%s%cqsctest-x509-%s", root, QSC_FOLDERUTILS_DELIMITER, suffix);

	if (length < 0 || (size_t)length >= sizeof(ctx->directory))
	{
		return false;
	}

	length = snprintf(ctx->pempath, sizeof(ctx->pempath), "%s%cobject.pem", ctx->directory, QSC_FOLDERUTILS_DELIMITER);

	if (length < 0 || (size_t)length >= sizeof(ctx->pempath))
	{
		return false;
	}

#if defined(QSC_SYSTEM_OS_WINDOWS)
	return qsc_folderutils_create_directory(ctx->directory);
#else
	return mkdir(ctx->directory, S_IRWXU) == 0;
#endif
}

/*! \brief Exercise high-level CRL file loading with the freshly signed profile fixture.
 * \param ctx: Profile results and PEM input.
 * \param length: Valid byte count including the optional terminator.
 */
static void test_crl_file(stage6_test_context* ctx, size_t length)
{
	bool result = length > 1U && length <= sizeof(ctx->pem) &&
		qsc_fileutils_copy_object_to_file(ctx->pempath, ctx->pem, length - 1U) &&
		qsc_x509w_crl_load_file(ctx->pempath, &ctx->crl) == QSC_X509W_STATUS_SUCCESS &&
		qsc_x509_qsc_crl_signature_verify(&ctx->crl, &ctx->certs[1U], &ctx->state);

	stage6_report(ctx, "CRL PEM file reload and signature verification", result);
}

/*! \brief Exercise transactional bundle parsing, borrowing and independent export with unequal certificate lengths.
 * \param ctx: Profile fixtures and reporting state.
 * \param keypath: Independent DER private key path.
 * \param csrpath: Independent PEM CSR path.
 */
static void test_wrapper_storage(stage6_test_context* ctx, const char* keypath, const char* csrpath)
{
	const char* path = ctx->pempath;
	qsc_x509w_trust_store* store;
	qsc_x509w_server_identity* identity;
	qsc_x509w_tls_local_certificate local = { 0 };
	qsc_x509_chain chain = { 0 };
	qsc_x509_store low = { 0 };
	char* pem;
	size_t first = 0U;
	size_t second = 0U;
	size_t capacity;
	bool ready;
	bool result;

	store = (qsc_x509w_trust_store*)qsc_memutils_malloc(sizeof(*store));
	identity = (qsc_x509w_server_identity*)qsc_memutils_malloc(sizeof(*identity));
	ready = qsc_x509_pem_encode_certificate(ctx->der[0U], ctx->certs[0U].derlen, NULL, &first) == QSC_ASN1_STATUS_BUFFER_TOO_SMALL &&
		qsc_x509_pem_encode_certificate(ctx->der[1U], ctx->certs[1U].derlen, NULL, &second) == QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
	ready = ready && first > 1U && second > 1U && first <= SIZE_MAX - second;
	pem = ready ? (char*)qsc_memutils_malloc(first + second) : NULL;
	ready = ready && store != NULL && identity != NULL && pem != NULL;

	if (ready)
	{
		qsc_x509w_trust_store_initialize(store);
		qsc_x509w_server_identity_initialize(identity);
		qsc_x509w_tls_local_certificate_initialize(&local);
		ready = qsc_x509_pem_encode_certificate(ctx->der[0U], ctx->certs[0U].derlen, pem, &first) == QSC_ASN1_STATUS_SUCCESS &&
			qsc_x509_pem_encode_certificate(ctx->der[1U], ctx->certs[1U].derlen, pem + first - 1U, &second) == QSC_ASN1_STATUS_SUCCESS;
		capacity = ready ? first + second - 2U : 0U;
		result = ready && qsc_fileutils_copy_object_to_file(path, pem, first - 1U) &&
			qsc_x509w_certificate_load_file(path, &ctx->certificate) == QSC_X509W_STATUS_SUCCESS &&
			ctx->certificate.derowned && qsc_x509_qsc_signature_verify(&ctx->certificate, &ctx->certs[1U], &ctx->state);
		stage6_report(ctx, "Single certificate PEM file owns independently verifiable DER", result);
		result = result && qsc_x509w_certificate_load_memory(ctx->certificate.der, ctx->certificate.derlen, &ctx->certificate) == QSC_X509W_STATUS_SUCCESS &&
			ctx->certificate.derowned && qsc_x509_qsc_signature_verify(&ctx->certificate, &ctx->certs[1U], &ctx->state);
		stage6_report(ctx, "Re-decode a certificate from its current owned DER", result);
		result = ready && qsc_fileutils_copy_object_to_file(path, pem, capacity) &&
			qsc_x509w_certificate_chain_load_file(path, identity->certificates, 2U, &chain) == QSC_X509W_STATUS_SUCCESS &&
			chain.count == 2U && chain.certificates[0U].derowned && chain.certificates[1U].derowned;
		stage6_report(ctx, "Two-certificate file retains both DER allocations", result);
		result = ready && qsc_x509_store_load_pem_bundle(pem, capacity, store->anchors, 2U, &low) == QSC_ASN1_STATUS_SUCCESS &&
			low.count == 2U && low.anchors[0U].selfsigned == false && low.anchors[1U].selfsigned &&
			qsc_x509_qsc_signature_verify(&low.anchors[0U].certificate, &low.anchors[1U].certificate, &ctx->state);
		stage6_report(ctx, "Multi-entry anchor bundle uses the correct certificate stride", result);
		qsc_x509_store_free(&low);
		result = capacity > 10U && qsc_x509_store_load_pem_bundle(pem, capacity - 10U, store->anchors, 2U, &low) != QSC_ASN1_STATUS_SUCCESS &&
			low.count == 0U && store->anchors[0U].certificate.der == NULL;
		stage6_report(ctx, "Truncated second anchor releases the first allocation", result);
		result = qsc_x509w_trust_store_add_anchor_bundle_file(store, path, false) == QSC_X509W_STATUS_SUCCESS &&
			store->store.count == 2U && qsc_x509_qsc_signature_verify(&store->anchors[0U].certificate, &store->anchors[1U].certificate, &ctx->state);
		stage6_report(ctx, "Trust-store bundle file clones independent anchors", result);
		store->store.capacity = 3U;
		result = qsc_x509w_trust_store_add_anchor_bundle_file(store, path, false) == QSC_X509W_STATUS_STORE_FULL &&
			store->store.count == 2U && store->anchors[2U].certificate.der == NULL;
		stage6_report(ctx, "Store-full rollback preserves existing anchors", result);
		result = qsc_x509w_private_key_load_file(keypath, &identity->privatekey) == QSC_X509W_STATUS_SUCCESS &&
			qsc_x509w_csr_load_file(csrpath, &ctx->csr) == QSC_X509W_STATUS_SUCCESS && qsc_x509_csr_verify(&ctx->csr);
		stage6_report(ctx, "Private-key DER file and independent CSR PEM file load", result);
		stage6_report(ctx, "Re-decode and verify a CSR from its current owned DER", result &&
			qsc_x509_csr_decode_der(&ctx->csr, ctx->csr.der, ctx->csr.derlen) == QSC_ASN1_STATUS_SUCCESS &&
			qsc_x509_csr_verify(&ctx->csr));
		result = qsc_x509w_tls_local_certificate_from_identity(identity, qsc_tls_sig_none, &local) == QSC_X509W_STATUS_SUCCESS &&
			local.chainlength == 1U;
		identity->intermediatecount = 1U;
		result = result && qsc_x509w_tls_local_certificate_from_identity(identity, qsc_tls_sig_none, &local) == QSC_X509W_STATUS_SUCCESS &&
			local.chainlength == 2U && local.chain[1U].data == local.chainder + local.chain[0U].datalen &&
			qsc_memutils_are_equal(local.chain[1U].data, ctx->der[1U], ctx->certs[1U].derlen);
		stage6_report(ctx, "TLS export replaces one certificate with two contiguous DER views", result);
		identity->intermediatecount = SIZE_MAX;
		result = qsc_x509w_tls_local_certificate_from_identity(identity, qsc_tls_sig_none, &local) != QSC_X509W_STATUS_SUCCESS &&
			local.chainlength == 2U;
		stage6_report(ctx, "Failed TLS export preserves the previous chain", result);
		qsc_x509w_server_identity_clear(identity);
		stage6_report(ctx, "Identity cleanup bounds an invalid intermediate count",
			identity->intermediatecount == 0U && identity->certificates[0U].der == NULL && identity->certificates[1U].der == NULL);
		result = local.chainlength == 2U && qsc_memutils_are_equal(local.chain[0U].data, ctx->der[0U], ctx->certs[0U].derlen);
		stage6_report(ctx, "TLS export remains readable after source identity release", result);
		qsc_x509w_tls_local_certificate_dispose(&local);
		qsc_x509w_tls_local_certificate_dispose(&local);
		stage6_report(ctx, "Repeated TLS disposal clears chain views and signing key", local.chainder == NULL &&
			local.chainlength == 0U && local.privatekeylen == 0U && qsc_memutils_zeroed(local.privatekeydata, sizeof(local.privatekeydata)));
		qsc_x509w_trust_store_clear(store);
		qsc_x509_certificate_clear(&ctx->certificate);
		qsc_x509_csr_clear(&ctx->csr);
	}
	else
	{
		stage6_report(ctx, "Prepare isolated wrapper-storage fixtures", false);
	}

	if (pem != NULL)
	{
		qsc_memutils_alloc_free(pem);
	}

	if (identity != NULL)
	{
		qsc_memutils_alloc_free(identity);
	}

	if (store != NULL)
	{
		qsc_memutils_alloc_free(store);
	}
}

/*!
 * \brief Verify exact PEM sizing against a freshly signed DER revocation list.
 * \param ctx: Profile diagnostics and scratch storage.
 * \param derlen: Number of signed bytes in the output buffer.
 */
static void test_crl_pem_capacity(stage6_test_context* ctx, size_t derlen)
{
	size_t required = 0U;
	size_t capacity;
	bool sized;
	bool encoded;

	sized = qsc_x509_crl_der_encode_pem(ctx->output, derlen, NULL, &required) == QSC_ASN1_STATUS_BUFFER_TOO_SMALL &&
		required > 1U && required <= sizeof(ctx->pem);
	stage6_report(ctx, "CRL PEM query returns a usable capacity", sized);
	capacity = sized ? required - 1U : 0U;
	stage6_report(ctx, "One-byte-short CRL PEM buffer reports the exact required capacity", sized &&
		qsc_x509_crl_der_encode_pem(ctx->output, derlen, ctx->pem, &capacity) == QSC_ASN1_STATUS_BUFFER_TOO_SMALL &&
		capacity == required);
	capacity = required;
	encoded = sized && qsc_x509_crl_der_encode_pem(ctx->output, derlen, ctx->pem, &capacity) == QSC_ASN1_STATUS_SUCCESS &&
		capacity == required && ctx->pem[required - 1U] == '\0';
	stage6_report(ctx, "Exact-size CRL PEM buffer includes its terminator", encoded);
}

/*! \brief Construct and verify an SLH-DSA CRL carrying a revoked leaf serial.
 * \param ctx: Caller-owned profile context.
 */
static void test_crl_writer(stage6_test_context* ctx)
{
	size_t len;
	size_t pemlen;
	bool res;

	qsc_x509_crl_builder_initialize(&ctx->crlbuilder);
	len = sizeof(ctx->output);
	res = qsc_x509_crl_builder_set_issuer(&ctx->crlbuilder, &ctx->certs[1U].subject) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_crl_builder_set_update_times(&ctx->crlbuilder, &ctx->certs[1U].validity.notbefore, &ctx->certs[1U].validity.notafter) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_crl_builder_set_signature_algorithm(&ctx->crlbuilder, &ctx->keys[1U].algorithm) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_crl_builder_validate_issuer(&ctx->crlbuilder, &ctx->certs[1U]) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_crl_builder_add_revoked_serial(&ctx->crlbuilder, ctx->certs[0U].serialnumber, ctx->certs[0U].serialnumberlen,
		&ctx->certs[1U].validity.notbefore) == QSC_ASN1_STATUS_SUCCESS;
	stage6_report(ctx, "Reject short signature callback in CRL writer", res &&
		qsc_x509_crl_builder_sign(&ctx->crlbuilder, test_short_sign, NULL, ctx->output, &len) == QSC_ASN1_STATUS_OUT_OF_RANGE);
	len = sizeof(ctx->output);
	res = res && qsc_x509_crl_builder_sign(&ctx->crlbuilder, test_sign, &ctx->keys[1U], ctx->output, &len) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_crl_decode_der(ctx->output, len, &ctx->crl) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_qsc_crl_signature_verify(&ctx->crl, &ctx->certs[1U], &ctx->state) &&
		qsc_x509_crl_is_revoked(&ctx->crl, &ctx->certs[0U]);
	stage6_report(ctx, "Build, sign and verify SLH-DSA CRL and revoked serial", res);

	if (res == true && ctx->crl.signaturelen != 0U)
	{
		const uint8_t* saved = ctx->crl.signature;
		uint8_t* altered = (uint8_t*)ctx->pem;
		qsc_memutils_copy(altered, saved, ctx->crl.signaturelen);
		altered[0U] ^= 1U;
		ctx->crl.signature = altered;
		stage6_report(ctx, "Reject tampered SLH-DSA CRL", !qsc_x509_qsc_crl_signature_verify(&ctx->crl, &ctx->certs[1U], &ctx->state));
		ctx->crl.signature = saved;
	}
	else
	{
		stage6_report(ctx, "Reject tampered SLH-DSA CRL", false);
	}

	pemlen = sizeof(ctx->pem);
	res = res && qsc_x509_pem_encode_crl(ctx->output, len, ctx->pem, &pemlen) == QSC_ASN1_STATUS_SUCCESS;
	qsc_x509_crl_clear(&ctx->crl);
	stage6_report(ctx, "Generated SLH-DSA CRL DER to PEM and back", res &&
		qsc_x509_crl_decode_pem(ctx->pem, pemlen, &ctx->crl) == QSC_ASN1_STATUS_SUCCESS &&
		qsc_x509_qsc_crl_signature_verify(&ctx->crl, &ctx->certs[1U], &ctx->state) && qsc_x509_crl_is_revoked(&ctx->crl, &ctx->certs[0U]));

	if (res)
	{
		test_crl_file(ctx, pemlen);
		stage6_report(ctx, "Re-decode and verify a CRL from its current owned DER",
			qsc_x509_crl_decode_der(ctx->crl.der, ctx->crl.derlen, &ctx->crl) == QSC_ASN1_STATUS_SUCCESS &&
			qsc_x509_qsc_crl_signature_verify(&ctx->crl, &ctx->certs[1U], &ctx->state));
		test_crl_pem_capacity(ctx, len);
	}

	qsc_x509_crl_clear(&ctx->crl);
}

/*! \brief Check all legacy and new OID registry entries for reverse-lookup consistency.
 * \return True if all registry lookups are consistent.
 */
static bool stage6_oid_registry(void)
{
	const qsc_oid_entry* entry;
	qsc_asn1_oid oid;
	size_t i;
	bool res;

	res = true;

	for (i = 0U; i < qsc_oid_registry_count(); ++i)
	{
		entry = qsc_oid_registry_at(i);

		if (entry == NULL || qsc_oid_get_entry(entry->id) != entry ||
			!qsc_oid_to_asn1(entry->id, &oid) || qsc_oid_identify(&oid) != entry->id)
		{
			qsctest_print_line("[FAIL] Inconsistent OID registry entry.");
			res = false;
		}
	}

	return res;
}

/*! \brief Run all X.509 checks for a single explicitly selected profile.
 * \param profile: Immutable profile name used in diagnostics.
 * \param leafpath: Independent leaf DER certificate.
 * \param leafkey: Independent leaf PKCS #8 DER key.
 * \param capath: Independent root DER certificate.
 * \param cakey: Independent root PKCS #8 DER key.
 * \param csrpath: Independent leaf PEM CSR.
 * \param oid: Expected algorithm identifier.
 * \param pubsize: Expected public key size in bytes.
 * \param sigsize: Expected signature size in bytes.
 * \return True if fixtures loaded and all assertions passed.
 */
static bool stage6_profile(const char* profile, const char* leafpath, const char* leafkey, const char* capath,
	const char* cakey, const char* csrpath, qsc_oid_id oid, size_t pubsize, size_t sigsize)
{
	stage6_test_context* ctx;
	bool res;

	res = false;
	ctx = (stage6_test_context*)qsc_memutils_calloc(1U, sizeof(*ctx));

	if (ctx != NULL)
	{
		ctx->profile = profile;

		if (stage6_create_directory(ctx) == false)
		{
			stage6_report(ctx, "Create temporary X.509 test directory", false);
		}
		else if (test_load(ctx, leafpath, leafkey, 0U) && test_load(ctx, capath, cakey, 1U))
		{
			qsc_x509_qsc_verify_state_initialize(&ctx->state, NULL, 0U);
			test_profile(ctx, oid, pubsize, sigsize);
			test_external_certificates(ctx);
			test_storage_bounds(ctx);
			test_chain(ctx);
			test_spki(ctx);
			test_key_roundtrip(ctx);
			test_pem_roundtrip(ctx);
			test_certificate_writer(ctx);
			test_csr_writer(ctx, csrpath);
			test_crl_writer(ctx);
			test_wrapper_storage(ctx, leafkey, csrpath);
			if (qsc_fileutils_exists(ctx->pempath) && qsc_fileutils_delete(ctx->pempath) == false)
			{
				stage6_report(ctx, "Remove temporary PEM file", false);
			}

			stage6_report(ctx, "Remove temporary X.509 test directory", qsc_folderutils_delete_directory(ctx->directory));
			res = ctx->failures == 0U;
		}
		else
		{
			stage6_report(ctx, "Load independent certificates and PKCS #8 keys", false);
			stage6_report(ctx, "Remove temporary X.509 test directory after fixture failure", qsc_folderutils_delete_directory(ctx->directory));
		}

		qsc_x509_certificate_clear(&ctx->certs[0U]);
		qsc_x509_certificate_clear(&ctx->certs[1U]);
		qsc_memutils_secure_erase(ctx, sizeof(*ctx));
		qsc_memutils_alloc_free(ctx);
	}
	else
	{
		qsctest_print_safe("[FAIL] ");
		qsctest_print_safe(profile);
		qsctest_print_line(": Allocate SLH-DSA test context.");
	}

	return res;
}

/*! \brief Qualify the SHAKE-128s profile against independent fixtures.
 * \return True when all profile tests pass.
 */
static bool stage6_shake128s(void)
{
	return stage6_profile("SLH-DSA-SHAKE-128s",
		"X509/Vectors/Stage6/shake128s/leaf.cert.der", "X509/Vectors/Stage6/shake128s/leaf.key.der",
		"X509/Vectors/Stage6/shake128s/ca.cert.der", "X509/Vectors/Stage6/shake128s/ca.key.der",
		"X509/Vectors/Stage6/shake128s/leaf.csr.pem", QSC_OID_ID_SLH_DSA_SHAKE_128S, 32U, 7856U);
}

/*! \brief Qualify the SHAKE-128f profile against independent fixtures.
 * \return True when all profile tests pass.
 */
static bool stage6_shake128f(void)
{
	return stage6_profile("SLH-DSA-SHAKE-128f",
		"X509/Vectors/Stage6/shake128f/leaf.cert.der", "X509/Vectors/Stage6/shake128f/leaf.key.der",
		"X509/Vectors/Stage6/shake128f/ca.cert.der", "X509/Vectors/Stage6/shake128f/ca.key.der",
		"X509/Vectors/Stage6/shake128f/leaf.csr.pem", QSC_OID_ID_SLH_DSA_SHAKE_128F, 32U, 17088U);
}

/*! \brief Qualify the SHAKE-192s profile against independent fixtures.
 * \return True when all profile tests pass.
 */
static bool stage6_shake192s(void)
{
	return stage6_profile("SLH-DSA-SHAKE-192s",
		"X509/Vectors/Stage6/shake192s/leaf.cert.der", "X509/Vectors/Stage6/shake192s/leaf.key.der",
		"X509/Vectors/Stage6/shake192s/ca.cert.der", "X509/Vectors/Stage6/shake192s/ca.key.der",
		"X509/Vectors/Stage6/shake192s/leaf.csr.pem", QSC_OID_ID_SLH_DSA_SHAKE_192S, 48U, 16224U);
}

/*! \brief Qualify the SHAKE-192f profile against independent fixtures.
 * \return True when all profile tests pass.
 */
static bool stage6_shake192f(void)
{
	return stage6_profile("SLH-DSA-SHAKE-192f",
		"X509/Vectors/Stage6/shake192f/leaf.cert.der", "X509/Vectors/Stage6/shake192f/leaf.key.der",
		"X509/Vectors/Stage6/shake192f/ca.cert.der", "X509/Vectors/Stage6/shake192f/ca.key.der",
		"X509/Vectors/Stage6/shake192f/leaf.csr.pem", QSC_OID_ID_SLH_DSA_SHAKE_192F, 48U, 35664U);
}

/*! \brief Qualify the SHAKE-256s profile against independent fixtures.
 * \return True when all profile tests pass.
 */
static bool stage6_shake256s(void)
{
	return stage6_profile("SLH-DSA-SHAKE-256s",
		"X509/Vectors/Stage6/shake256s/leaf.cert.der", "X509/Vectors/Stage6/shake256s/leaf.key.der",
		"X509/Vectors/Stage6/shake256s/ca.cert.der", "X509/Vectors/Stage6/shake256s/ca.key.der",
		"X509/Vectors/Stage6/shake256s/leaf.csr.pem", QSC_OID_ID_SLH_DSA_SHAKE_256S, 64U, 29792U);
}

/*! \brief Qualify the SHAKE-256f profile against independent fixtures.
 * \return True when all profile tests pass.
 */
static bool stage6_shake256f(void)
{
	return stage6_profile("SLH-DSA-SHAKE-256f",
		"X509/Vectors/Stage6/shake256f/leaf.cert.der", "X509/Vectors/Stage6/shake256f/leaf.key.der",
		"X509/Vectors/Stage6/shake256f/ca.cert.der", "X509/Vectors/Stage6/shake256f/ca.key.der",
		"X509/Vectors/Stage6/shake256f/leaf.csr.pem", QSC_OID_ID_SLH_DSA_SHAKE_256F, 64U, 49856U);
}

/*!
 * \brief Run the six SLH-DSA SHAKE X.509 profile tests and OID regression.
 * \return True only if all tests pass.
 * \note Sequential test runner; requires the bundled test-only fixtures under
 * X509/Vectors/Stage6, relative to the QSCTest working directory.
 */
bool qsctest_x509_stage6_sphincsplus_tests(void)
{
	bool res;

	res = true;

	if (stage6_oid_registry() == true)
	{
		qsctest_print_line("[PASS] X.509 Stage 6 OID registry regression.");
	}
	else
	{
		qsctest_print_line("[FAIL] X.509 Stage 6 OID registry regression.");
		res = false;
	}

	if (stage6_shake128s() == true)
	{
		qsctest_print_line("[PASS] X.509 Stage 6 SLH-DSA-SHAKE-128s profile.");
	}
	else
	{
		qsctest_print_line("[FAIL] X.509 Stage 6 SLH-DSA-SHAKE-128s profile.");
		res = false;
	}

	if (stage6_shake128f() == true)
	{
		qsctest_print_line("[PASS] X.509 Stage 6 SLH-DSA-SHAKE-128f profile.");
	}
	else
	{
		qsctest_print_line("[FAIL] X.509 Stage 6 SLH-DSA-SHAKE-128f profile.");
		res = false;
	}

	if (stage6_shake192s() == true)
	{
		qsctest_print_line("[PASS] X.509 Stage 6 SLH-DSA-SHAKE-192s profile.");
	}
	else
	{
		qsctest_print_line("[FAIL] X.509 Stage 6 SLH-DSA-SHAKE-192s profile.");
		res = false;
	}

	if (stage6_shake192f() == true)
	{
		qsctest_print_line("[PASS] X.509 Stage 6 SLH-DSA-SHAKE-192f profile.");
	}
	else
	{
		qsctest_print_line("[FAIL] X.509 Stage 6 SLH-DSA-SHAKE-192f profile.");
		res = false;
	}

	if (stage6_shake256s() == true)
	{
		qsctest_print_line("[PASS] X.509 Stage 6 SLH-DSA-SHAKE-256s profile.");
	}
	else
	{
		qsctest_print_line("[FAIL] X.509 Stage 6 SLH-DSA-SHAKE-256s profile.");
		res = false;
	}

	if (stage6_shake256f() == true)
	{
		qsctest_print_line("[PASS] X.509 Stage 6 SLH-DSA-SHAKE-256f profile.");
	}
	else
	{
		qsctest_print_line("[FAIL] X.509 Stage 6 SLH-DSA-SHAKE-256f profile.");
		res = false;
	}

	return res;
}
