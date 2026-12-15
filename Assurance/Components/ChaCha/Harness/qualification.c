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

/*! \file qualification.c
 * \brief QSA-16 native correctness and lifecycle qualification with public fixtures.
 * \details Standalone non-interactive executable; each test is called explicitly.
 */
#include "chacha.h"
#include "poly1305.h"
#include "intutils.h"
#include "memutils.h"
#include <stdio.h>
#include <stdlib.h>

/*! \brief Maximum public fixture payload in bytes. */
#define QSA16_MAX_MESSAGE 8320U
/*! \brief Maximum public fixture AAD in bytes. */
#define QSA16_MAX_AAD 33U
/*! \brief Maximum records in a fixture file. */
#define QSA16_MAX_RECORDS 512U

/*! \brief Fixed-capacity synthetic fixture, owned by the caller. */
typedef struct
{
	uint8_t key[32U]; /*!< Public fixture key. */
	uint8_t nonce[12U]; /*!< Public fixture nonce. */
	uint8_t aad[QSA16_MAX_AAD]; /*!< Associated data. */
	uint8_t message[QSA16_MAX_MESSAGE]; /*!< Input payload. */
	uint8_t expected[QSA16_MAX_MESSAGE + 16U]; /*!< Independent expected bytes. */
	size_t keylen; /*!< Key size in bytes. */
	size_t aadlen; /*!< AAD size in bytes. */
	size_t msglen; /*!< Payload size in bytes. */
	size_t explen; /*!< Expected result size in bytes. */
	uint32_t counter; /*!< Public initial stream counter. */
} qsa16_fixture; /*!< Fixture type. */

/*! \brief Open a binary fixture file for reading.
 * \param path: Non-null path; caller retains ownership.
 * \return Owned stream or NULL on failure; caller closes it.
 */
static FILE* qsa16_open(const char* path)
{
	FILE* fp;

	fp = NULL;
#if defined(_MSC_VER)
	if (fopen_s(&fp, path, "rb") != 0)
	{
		fp = NULL;
	}
#else
	fp = fopen(path, "rb");
#endif
	return fp;
}

/*! \brief Read and validate one fixture record.
 * \param fp: Open stream; not closed by this function.
 * \param rec: Writable fixture storage.
 * \return True on complete bounded input; false on malformed or truncated data.
 */
static bool qsa16_read(FILE* fp, qsa16_fixture* rec)
{
	uint8_t hdr[20U];
	bool res;

	res = false;
	if (fread(hdr, 1U, sizeof(hdr), fp) == sizeof(hdr))
	{
		rec->keylen = qsc_intutils_le8to32(hdr);
		rec->aadlen = qsc_intutils_le8to32(hdr + 4U);
		rec->msglen = qsc_intutils_le8to32(hdr + 8U);
		rec->explen = qsc_intutils_le8to32(hdr + 12U);
		rec->counter = qsc_intutils_le8to32(hdr + 16U);
		if ((rec->keylen == 16U || rec->keylen == 32U) && rec->aadlen <= sizeof(rec->aad) &&
			rec->msglen <= sizeof(rec->message) && rec->explen <= sizeof(rec->expected))
		{
			res = fread(rec->key, 1U, rec->keylen, fp) == rec->keylen &&
				fread(rec->nonce, 1U, sizeof(rec->nonce), fp) == sizeof(rec->nonce) &&
				fread(rec->aad, 1U, rec->aadlen, fp) == rec->aadlen &&
				fread(rec->message, 1U, rec->msglen, fp) == rec->msglen &&
				fread(rec->expected, 1U, rec->explen, fp) == rec->explen;
		}
	}
	return res;
}

/*! \brief Read the exact record count and check a nonempty bounded corpus.
 * \param fp: Open stream at its beginning.
 * \param count: Writable record count.
 * \return True on valid count.
 */
static bool qsa16_count(FILE* fp, uint32_t* count)
{
	uint8_t buf[4U];
	bool res;

	res = fp != NULL && fread(buf, 1U, sizeof(buf), fp) == sizeof(buf);
	if (res)
	{
		*count = qsc_intutils_le8to32(buf);
		res = *count != 0U && *count <= QSA16_MAX_RECORDS;
	}
	return res;
}

/*! \brief Compare stream output with public independent answers.
 * \param path: Corpus path.
 * \param split: True for partitioned exact in-place operation.
 * \return True only if all cases and file framing agree.
 */
static bool qsa16_stream_vectors(const char* path, bool split)
{
	qsa16_fixture rec;
	qsc_chacha_state ctx;
	qsc_chacha_keyparams kp;
	uint8_t out[QSA16_MAX_MESSAGE];
	FILE* fp;
	uint32_t count = 0U;
	uint32_t i;
	size_t first;
	bool res;

	fp = qsa16_open(path);
	res = qsa16_count(fp, &count);
	for (i = 0U; res && i < count; ++i)
	{
		res = qsa16_read(fp, &rec) && rec.explen == rec.msglen && rec.aadlen == 0U;
		if (res)
		{
			kp.key = rec.key;
			kp.keylen = rec.keylen;
			kp.nonce = rec.nonce;
			qsc_chacha_initialize(&ctx, &kp);
			/* Public counter selection for RFC block fixtures. */
			ctx.state[12U] = rec.counter;
			if (split)
			{
				if (rec.msglen != 0U)
				{
					qsc_memutils_copy(out, rec.message, rec.msglen);
				}
				first = rec.msglen < 17U ? rec.msglen : 17U;
				res = qsc_chacha_transform_checked(&ctx, out, out, first) &&
					qsc_chacha_transform_checked(&ctx, NULL, NULL, 0U) &&
					qsc_chacha_transform_checked(&ctx, out + first, out + first, rec.msglen - first);
			}
			else
			{
				res = qsc_chacha_transform_checked(&ctx, out, rec.message, rec.msglen);
			}
			res = res && (rec.msglen == 0U || qsc_memutils_are_equal(out, rec.expected, rec.msglen));
			qsc_chacha_dispose(&ctx);
		}
		if (!res)
		{
			fprintf(stderr, "stream fixture %u failed: %s\n", (unsigned)i, path);
		}
	}
	if (fp != NULL)
	{
		res = res && fgetc(fp) == EOF && !ferror(fp);
		res = fclose(fp) == 0 && res;
	}
	printf("Stream records completed: %u/%u\n", (unsigned)i, (unsigned)count);
	return res;
}

/*! \brief Compare standalone Poly1305 with independent tags.
 * \param path: Corpus path.
 * \param split: True for incremental and block-update processing.
 * \return True on complete agreement and correct verification results.
 */
static bool qsa16_poly_vectors(const char* path, bool split)
{
	qsa16_fixture rec;
	qsc_poly1305_state ctx;
	uint8_t tag[16U];
	FILE* fp;
	uint32_t count = 0U;
	uint32_t i;
	size_t first;
	size_t offset;
	bool res;

	fp = qsa16_open(path);
	res = qsa16_count(fp, &count);
	for (i = 0U; res && i < count; ++i)
	{
		res = qsa16_read(fp, &rec) && rec.keylen == 32U && rec.explen == 16U && rec.aadlen == 0U;
		if (res)
		{
			if (split)
			{
				qsc_poly1305_initialize(&ctx, rec.key);
				first = rec.msglen < 7U ? rec.msglen : 7U;
				qsc_poly1305_update(&ctx, rec.message, first);
				offset = first;
				while (rec.msglen - offset >= 16U)
				{
					qsc_poly1305_blockupdate(&ctx, rec.message + offset);
					offset += 16U;
				}
				qsc_poly1305_update(&ctx, rec.message + offset, rec.msglen - offset);
				qsc_poly1305_finalize(&ctx, tag);
				qsc_poly1305_dispose(&ctx);
			}
			else
			{
				qsc_poly1305_compute(tag, rec.message, rec.msglen, rec.key);
			}
			res = qsc_memutils_are_equal(tag, rec.expected, sizeof(tag)) &&
				qsc_poly1305_verify(rec.expected, rec.message, rec.msglen, rec.key) == 0;
		}
		if (!res)
		{
			fprintf(stderr, "Poly1305 fixture %u failed: %s\n", (unsigned)i, path);
		}
	}
	if (fp != NULL)
	{
		res = res && fgetc(fp) == EOF && !ferror(fp);
		res = fclose(fp) == 0 && res;
	}
	printf("Poly1305 records completed: %u/%u\n", (unsigned)i, (unsigned)count);
	return res;
}

/*! \brief Evaluate authenticated encryption and decryption against public records.
 * \param path: Corpus path.
 * \param in_place: True for supported exact in-place encryption/decryption.
 * \return True on complete reference agreement and valid plaintext recovery.
 */
static bool qsa16_aead_vectors(const char* path, bool in_place)
{
	qsa16_fixture rec;
	qsc_chacha_poly1305_state ctx;
	qsc_chacha_keyparams kp;
	uint8_t out[QSA16_MAX_MESSAGE + 16U];
	uint8_t plain[QSA16_MAX_MESSAGE];
	FILE* fp;
	uint32_t count = 0U;
	uint32_t i;
	bool res;

	fp = qsa16_open(path);
	res = qsa16_count(fp, &count);
	for (i = 0U; res && i < count; ++i)
	{
		res = qsa16_read(fp, &rec) && rec.explen == rec.msglen + 16U;
		if (res)
		{
			kp.key = rec.key;
			kp.keylen = rec.keylen;
			kp.nonce = rec.nonce;
			qsc_chacha_poly1305_initialize(&ctx, &kp);
			qsc_chacha_poly1305_set_associated(&ctx, rec.aad, rec.aadlen);
			if (in_place)
			{
				if (rec.msglen != 0U)
				{
					qsc_memutils_copy(out, rec.message, rec.msglen);
				}
				res = qsc_chacha_poly1305_encrypt_checked(&ctx, out, out, rec.msglen);
			}
			else
			{
				res = qsc_chacha_poly1305_encrypt_checked(&ctx, out, rec.message, rec.msglen);
			}
			res = res && qsc_memutils_are_equal(out, rec.expected, rec.explen);
			qsc_chacha_poly1305_dispose(&ctx);
			qsc_chacha_poly1305_initialize(&ctx, &kp);
			qsc_chacha_poly1305_set_associated(&ctx, rec.aad, rec.aadlen);
			if (in_place)
			{
				res = res && qsc_chacha_poly1305_decrypt(&ctx, out, out, rec.explen) &&
					(rec.msglen == 0U || qsc_memutils_are_equal(out, rec.message, rec.msglen));
			}
			else
			{
				res = res && qsc_chacha_poly1305_decrypt(&ctx, plain, out, rec.explen) &&
					(rec.msglen == 0U || qsc_memutils_are_equal(plain, rec.message, rec.msglen));
			}
			qsc_chacha_poly1305_dispose(&ctx);
		}
		if (!res)
		{
			fprintf(stderr, "AEAD fixture %u failed: %s\n", (unsigned)i, path);
		}
	}
	if (fp != NULL)
	{
		res = res && fgetc(fp) == EOF && !ferror(fp);
		res = fclose(fp) == 0 && res;
	}
	printf("AEAD records completed: %u/%u\n", (unsigned)i, (unsigned)count);
	return res;
}

/*! \brief Check final-block capacity and preserved output on a checked refusal.
 * \return True on correct exhaustion and cached-tail handling; synthetic state only.
 */
static bool qsa16_counter_test(void)
{
	uint8_t key[32U] = { 0U };
	uint8_t nonce[12U] = { 0U };
	uint8_t input[64U] = { 0U };
	uint8_t output[64U] = { 0U };
	uint8_t sentinel = 0xA5U;
	qsc_chacha_state ctx;
	qsc_chacha_keyparams kp = { key, sizeof(key), nonce };
	bool res;

	qsc_chacha_initialize(&ctx, &kp);
	ctx.state[12U] = UINT32_MAX;
	res = qsc_chacha_transform_checked(&ctx, output, input, 1U) && ctx.exhausted && ctx.available == 63U;
	res = res && qsc_chacha_transform_checked(&ctx, output + 1U, input + 1U, 63U) && ctx.available == 0U;
	res = res && !qsc_chacha_transform_checked(&ctx, &sentinel, input, 1U) && sentinel == 0xA5U;
	qsc_chacha_dispose(&ctx);
	return res;
}

/*! \brief Check rejection of a synthetic record with a modified authentication tag.
 * \return True on rejection without plaintext output.
 */
static bool qsa16_rejection_test(void)
{
	uint8_t key[32U] = { 0U };
	uint8_t nonce[12U] = { 0U };
	uint8_t msg[1U] = { 1U };
	uint8_t record[17U];
	uint8_t output = 0xA5U;
	qsc_chacha_keyparams kp = { key, sizeof(key), nonce };
	qsc_chacha_poly1305_state ctx;
	bool res;

	qsc_chacha_poly1305_initialize(&ctx, &kp);
	res = qsc_chacha_poly1305_encrypt_checked(&ctx, record, msg, sizeof(msg));
	if (res)
	{
		record[16U] ^= 1U;
		qsc_chacha_poly1305_initialize(&ctx, &kp);
		res = !qsc_chacha_poly1305_decrypt(&ctx, &output, record, sizeof(record)) && output == 0xA5U;
	}
	qsc_chacha_poly1305_dispose(&ctx);
	return res;
}

/*! \brief Execute the individually named QSA-16 functional test groups.
 * \param argc: Argument count; seven fixture paths required.
 * \param argv: Paths ordered stream KAT, stream, Poly1305 KAT, Poly1305,
 * AEAD KAT, standard AEAD and legacy AEAD.
 * \return Zero only if all groups pass; nonzero on failure; no interactive wait.
 */
int main(int argc, char** argv)
{
	unsigned int passed = 0U;
	unsigned int failed = 0U;

	if (argc != 8)
	{
		fprintf(stderr, "QSA-16: seven fixture paths required.\n");
		return EXIT_FAILURE;
	}
	printf("QRCS QSA-16 ChaCha20 and Poly1305 native qualification\n");
	if (qsa16_stream_vectors(argv[1], false))
	{
		printf("[PASS] QSA-CHACHA-FUNC-001 RFC block known answer\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-CHACHA-FUNC-001 RFC block known answer\n");
		++failed;
	}

	if (qsa16_stream_vectors(argv[2], false))
	{
		printf("[PASS] QSA-CHACHA-FUNC-002 Stream reference agreement\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-CHACHA-FUNC-002 Stream reference agreement\n");
		++failed;
	}

	if (qsa16_stream_vectors(argv[2], true))
	{
		printf("[PASS] QSA-CHACHA-STATE-001 Partitioned in-place stream\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-CHACHA-STATE-001 Partitioned in-place stream\n");
		++failed;
	}

	if (qsa16_counter_test())
	{
		printf("[PASS] QSA-CHACHA-STATE-002 Final counter and cached tail\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-CHACHA-STATE-002 Final counter and cached tail\n");
		++failed;
	}

	if (qsa16_poly_vectors(argv[3], false))
	{
		printf("[PASS] QSA-POLY1305-FUNC-001 RFC Poly1305 known answer\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-POLY1305-FUNC-001 RFC Poly1305 known answer\n");
		++failed;
	}

	if (qsa16_poly_vectors(argv[4], false))
	{
		printf("[PASS] QSA-POLY1305-FUNC-002 Independent Poly1305 reference\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-POLY1305-FUNC-002 Independent Poly1305 reference\n");
		++failed;
	}

	if (qsa16_poly_vectors(argv[4], true))
	{
		printf("[PASS] QSA-POLY1305-STATE-001 Incremental Poly1305 update\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-POLY1305-STATE-001 Incremental Poly1305 update\n");
		++failed;
	}

	if (qsa16_aead_vectors(argv[5], false))
	{
		printf("[PASS] QSA-AEAD-FUNC-001-KAT RFC AEAD known answer\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-AEAD-FUNC-001-KAT RFC AEAD known answer\n");
		++failed;
	}

	if (qsa16_aead_vectors(argv[6], false))
	{
		printf("[PASS] QSA-AEAD-FUNC-001 Standard AEAD reference\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-AEAD-FUNC-001 Standard AEAD reference\n");
		++failed;
	}

	if (qsa16_aead_vectors(argv[7], false))
	{
		printf("[PASS] QSA-AEAD-FUNC-002 Legacy AEAD reference\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-AEAD-FUNC-002 Legacy AEAD reference\n");
		++failed;
	}

	if (qsa16_aead_vectors(argv[6], true))
	{
		printf("[PASS] QSA-AEAD-STATE-001 Exact in-place standard records\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-AEAD-STATE-001 Exact in-place standard records\n");
		++failed;
	}

	if (qsa16_rejection_test())
	{
		printf("[PASS] QSA-AEAD-STATE-002 Synthetic tag rejection\n");
		++passed;
	}
	else
	{
		fprintf(stderr, "[FAIL] QSA-AEAD-STATE-002 Synthetic tag rejection\n");
		++failed;
	}

	printf("Summary: %u passed, %u failed\n", passed, failed);
	return failed == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
}
