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

/*! \file software_token.c
 * \brief QSA-14C isolated SoftHSM public-fixture interoperability.
 * \details Test token contains only newly generated disposable keys.
 */
#include "hwpkcs11.h"
#include "async.h"
#include "stringutils.h"
#include "fileutils.h"
#include <stdio.h>

/*! \brief Independent session task context; live until all workers join. */
typedef struct qsa_session_context
{
	qsc_hw_pkcs11_module* module; /*!< Borrowed open module, shared read-only by workers. */
	uint64_t slot; /*!< Public initialized test-token slot. */
	bool results[8U]; /*!< Each worker owns exactly one distinct element. */
} qsa_session_context;

/*! \brief Find the initialized synthetic token by its public label.
 * \param module Borrowed open module, retained by caller.
 * \param slot Caller-owned output, set only on a match.
 * \return True on a unique usable match within the fixture's bounded slot count.
 */
static bool qsa_find_slot(qsc_hw_pkcs11_module* module, uint64_t* slot)
{
	qsc_hw_pkcs11_token_info info;
	uint64_t slots[16U];
	size_t count;
	size_t i;
	bool found;

	count = 16U;
	found = false;
	if (qsc_hw_pkcs11_slot_list(module, true, slots, &count) != qsc_hw_status_success || count > 16U)
	{
		return false;
	}

	for (i = 0U; i < count; ++i)
	{
		if (qsc_hw_pkcs11_token_info_get(module, slots[i], &info) == qsc_hw_status_success &&
			info.token_initialized && qsc_stringutils_strings_equal(info.label, "QSA-FIXTURE"))
		{
			if (found)
			{
				return false;
			}
			*slot = slots[i];
			found = true;
		}
	}
	return found;
}

/*! \brief Open and close one independently owned test session.
 * \param context Borrowed initialized task context, retained through join.
 * \param index Exclusive result index less than eight.
 */
static void qsa_session_task(void* context, size_t index)
{
	qsa_session_context* ctx;
	qsc_hw_pkcs11_session* session;

	ctx = (qsa_session_context*)context;
	session = NULL;
	ctx->results[index] = qsc_hw_pkcs11_session_open(&session, ctx->module, ctx->slot, false) == qsc_hw_status_success;
	if (session != NULL)
	{
		if (qsc_hw_pkcs11_session_close(&session) != qsc_hw_status_success)
		{
			ctx->results[index] = false;
		}
	}
	ctx->results[index] = ctx->results[index] && session == NULL;
}

/*! \brief Verify concurrent independent session open and close, without racing token login.
 * \param module_path Absolute path to the isolated SoftHSM module.
 * \return True when each joined worker opens and releases its own session.
 */
static bool qsa_parallel_sessions_test(const char* module_path)
{
	qsa_session_context ctx = { 0 };
	size_t i;
	bool pass;

	pass = qsc_hw_pkcs11_module_open(&ctx.module, module_path) == qsc_hw_status_success;
	pass = pass && qsa_find_slot(ctx.module, &ctx.slot);
	if (pass)
	{
		pass = qsc_async_parallel_for(qsa_session_task, &ctx, 8U);
		for (i = 0U; i < 8U; ++i)
		{
			if (!ctx.results[i])
			{
				printf("session worker %zu failed\n", i);
				pass = false;
			}
		}
	}
	if (ctx.module != NULL)
	{
		if (qsc_hw_pkcs11_module_close(&ctx.module) != qsc_hw_status_success)
		{
			pass = false;
		}
	}
	return pass && ctx.module == NULL;
}

/*! \brief Generate a disposable P-256 key, sign a public digest and retain public outputs.
 * \param module_path Absolute path to the isolated SoftHSM module.
 * \return True on correct status, sizes, fixture output and release of all handles.
 * \details Public signature is independently verified by the hosted OpenSC tool.
 * The generated persistent objects are confined to the runner's disposable token store.
 */
static bool qsa_token_sign_test(const char* module_path)
{
	qsc_hw_pkcs11_module* module;
	qsc_hw_pkcs11_session* session;
	qsc_hw_pkcs11_key* key;
	const uint8_t pin[6U] = { '1', '2', '3', '4', '5', '6' };
	const uint8_t id[2U] = { 0x51U, 0x41U };
	const uint8_t digest[32U] = { 1U, 2U, 3U, 4U };
	uint8_t public_key[65U] = { 0U };
	uint8_t signature[64U] = { 0U };
	uint64_t slot;
	size_t public_length;
	size_t signature_length;
	bool logged_in;
	bool pass;

	module = NULL;
	session = NULL;
	key = NULL;
	slot = 0U;
	logged_in = false;
	public_length = sizeof(public_key);
	signature_length = sizeof(signature);
	pass = qsc_hw_pkcs11_module_open(&module, module_path) == qsc_hw_status_success;
	pass = pass && qsa_find_slot(module, &slot);
	pass = pass && qsc_hw_pkcs11_session_open(&session, module, slot, true) == qsc_hw_status_success;
	if (pass)
	{
		logged_in = qsc_hw_pkcs11_session_login(session, pin, sizeof(pin)) == qsc_hw_status_success;
		pass = logged_in;
	}
	pass = pass && qsc_hw_pkcs11_key_generate(&key, session, id, sizeof(id), qsc_hw_algorithm_ecdsa_p256) == qsc_hw_status_success;
	pass = pass && qsc_hw_pkcs11_key_public(key, public_key, &public_length) == qsc_hw_status_success;
	pass = pass && public_length == sizeof(public_key) && public_key[0U] == 4U;
	pass = pass && qsc_hw_pkcs11_key_sign(key, digest, sizeof(digest), signature, &signature_length) == qsc_hw_status_success;
	pass = pass && signature_length == sizeof(signature);
	if (pass)
	{
		pass = qsc_fileutils_copy_object_to_file("digest.bin", digest, sizeof(digest)) &&
			qsc_fileutils_copy_object_to_file("signature.bin", signature, sizeof(signature)) &&
			qsc_fileutils_copy_object_to_file("public.bin", public_key, sizeof(public_key));
	}
	if (key != NULL)
	{
		if (qsc_hw_pkcs11_key_release(&key) != qsc_hw_status_success)
		{
			pass = false;
		}
	}
	if (logged_in)
	{
		if (qsc_hw_pkcs11_session_logout(session) != qsc_hw_status_success)
		{
			pass = false;
		}
	}
	if (session != NULL)
	{
		if (qsc_hw_pkcs11_session_close(&session) != qsc_hw_status_success)
		{
			pass = false;
		}
	}
	if (module != NULL)
	{
		if (qsc_hw_pkcs11_module_close(&module) != qsc_hw_status_success)
		{
			pass = false;
		}
	}
	return pass && key == NULL && session == NULL && module == NULL;
}

/*! \brief Run two named isolated software-token checks directly.
 * \param argc Must be two.
 * \param argv Program and absolute path to the disposable token module.
 * \return Zero on successful QSC checks; nonzero otherwise.
 */
int main(int argc, char** argv)
{
	int failures;

	if (argc != 2)
	{
		return 2;
	}
	failures = 0;
	puts("QSA-14C SoftHSM public-fixture qualification");
	if (qsa_parallel_sessions_test(argv[1U]))
	{
		puts("PASS QSA-14C-SW01: independent session lifecycle");
	}
	else
	{
		puts("FAIL QSA-14C-SW01: independent session lifecycle");
		++failures;
	}
	if (qsa_token_sign_test(argv[1U]))
	{
		puts("PASS QSA-14C-SW02: P-256 generation, public point, sign and release");
	}
	else
	{
		puts("FAIL QSA-14C-SW02: P-256 generation, public point, sign or release");
		++failures;
	}
	printf("Summary: %d failures\n", failures);
	return failures == 0 ? 0 : 1;
}
