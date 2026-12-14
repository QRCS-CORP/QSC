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

/*! \file sha2_performance.c
 * \brief Native Linux fixed-public-fixture timing measurements.
 */
#include "sha2.h"
#include "pbmac1.h"
#include <stdio.h>
#include <time.h>

/*! \brief Observable result prevents elimination of benchmark operations. */
static volatile uint8_t sink;

/*! \brief Monotonic wall time.
 * \return Seconds, or negative on clock failure.
 */
static double now(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
	{
		return -1.0;
	}
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

/*! \brief Measure digest SHA-256 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_digest256(void)
{
	static const uint8_t msg[4096U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 4096U; ++i)
		{
			qsc_sha256_compute(out, msg, sizeof(msg));
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 256 digest %zu %zu %.9f\n", sample - 1U, (size_t)16777216U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure hmac SHA-256 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_hmac256(void)
{
	static const uint8_t msg[4096U] = { 0U };
	static const uint8_t key[64U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 4096U; ++i)
		{
			qsc_hmac256_compute(out, msg, sizeof(msg), key, sizeof(key));
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 256 hmac %zu %zu %.9f\n", sample - 1U, (size_t)16777216U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure hkdf SHA-256 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_hkdf256(void)
{
	static const uint8_t msg[4096U] = { 0U };
	static const uint8_t key[64U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 10000U; ++i)
		{
			qsc_hkdf256_expand(out, sizeof(out), key, sizeof(key), msg, 16U);
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 256 hkdf %zu %zu %.9f\n", sample - 1U, (size_t)1280000U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure pbmac1 SHA-256 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_pbmac1256(void)
{
	static const uint8_t msg[4096U] = { 0U };
	static const uint8_t key[64U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;
	qsc_pbmac1_keyparams kp = { 0 };

	kp.password = key;
	kp.passwordlen = sizeof(key);
	kp.salt = msg;
	kp.saltlen = 16U;
	kp.iterations = 100U;
	kp.hash = qsc_pbmac1_hash_sha256;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 1000U; ++i)
		{
			if (!qsc_pbmac1_compute(out, &kp, msg, 32U))
			{
				return false;
			}
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 256 pbmac1 %zu %zu %.9f\n", sample - 1U, (size_t)1000U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure digest SHA-384 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_digest384(void)
{
	static const uint8_t msg[4096U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 4096U; ++i)
		{
			qsc_sha384_compute(out, msg, sizeof(msg));
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 384 digest %zu %zu %.9f\n", sample - 1U, (size_t)16777216U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure hmac SHA-384 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_hmac384(void)
{
	static const uint8_t msg[4096U] = { 0U };
	static const uint8_t key[64U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 4096U; ++i)
		{
			qsc_hmac384_compute(out, msg, sizeof(msg), key, sizeof(key));
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 384 hmac %zu %zu %.9f\n", sample - 1U, (size_t)16777216U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure hkdf SHA-384 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_hkdf384(void)
{
	static const uint8_t msg[4096U] = { 0U };
	static const uint8_t key[64U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 10000U; ++i)
		{
			qsc_hkdf384_expand(out, sizeof(out), key, sizeof(key), msg, 16U);
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 384 hkdf %zu %zu %.9f\n", sample - 1U, (size_t)1280000U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure pbmac1 SHA-384 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_pbmac1384(void)
{
	static const uint8_t msg[4096U] = { 0U };
	static const uint8_t key[64U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;
	qsc_pbmac1_keyparams kp = { 0 };

	kp.password = key;
	kp.passwordlen = sizeof(key);
	kp.salt = msg;
	kp.saltlen = 16U;
	kp.iterations = 100U;
	kp.hash = qsc_pbmac1_hash_sha384;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 1000U; ++i)
		{
			if (!qsc_pbmac1_compute(out, &kp, msg, 32U))
			{
				return false;
			}
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 384 pbmac1 %zu %zu %.9f\n", sample - 1U, (size_t)1000U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure digest SHA-512 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_digest512(void)
{
	static const uint8_t msg[4096U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 4096U; ++i)
		{
			qsc_sha512_compute(out, msg, sizeof(msg));
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 512 digest %zu %zu %.9f\n", sample - 1U, (size_t)16777216U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure hmac SHA-512 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_hmac512(void)
{
	static const uint8_t msg[4096U] = { 0U };
	static const uint8_t key[64U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 4096U; ++i)
		{
			qsc_hmac512_compute(out, msg, sizeof(msg), key, sizeof(key));
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 512 hmac %zu %zu %.9f\n", sample - 1U, (size_t)16777216U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure hkdf SHA-512 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_hkdf512(void)
{
	static const uint8_t msg[4096U] = { 0U };
	static const uint8_t key[64U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 10000U; ++i)
		{
			qsc_hkdf512_expand(out, sizeof(out), key, sizeof(key), msg, 16U);
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 512 hkdf %zu %zu %.9f\n", sample - 1U, (size_t)1280000U, end - begin);
		}
	}
	return true;
}

/*! \brief Measure pbmac1 SHA-512 over fixed public fixture with one warm-up and five samples.\n * \return True if all clock samples and operations complete.\n */
static bool measure_pbmac1512(void)
{
	static const uint8_t msg[4096U] = { 0U };
	static const uint8_t key[64U] = { 0U };
	uint8_t out[128U];
	double begin;
	double end;
	size_t sample;
	size_t i;
	qsc_pbmac1_keyparams kp = { 0 };

	kp.password = key;
	kp.passwordlen = sizeof(key);
	kp.salt = msg;
	kp.saltlen = 16U;
	kp.iterations = 100U;
	kp.hash = qsc_pbmac1_hash_sha512;

	for (sample = 0U; sample < 6U; ++sample)
	{
		begin = now();
		for (i = 0U; i < 1000U; ++i)
		{
			if (!qsc_pbmac1_compute(out, &kp, msg, 32U))
			{
				return false;
			}
			sink ^= out[0U];
		}
		end = now();
		if (begin < 0.0 || end <= begin)
		{
			return false;
		}
		if (sample != 0U)
		{
			printf("QSA_PERF 512 pbmac1 %zu %zu %.9f\n", sample - 1U, (size_t)1000U, end - begin);
		}
	}
	return true;
}

/*! \brief Execute named benchmarks directly.\n * \return Zero if each measurement completes.\n */
int main(void)
{
	size_t failed = 0U;

	if (measure_digest256())
	{
		printf("[PASS] QSA-SHA2-PERF-DIGEST-256\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-DIGEST-256\n");
		++failed;
	}
	if (measure_hmac256())
	{
		printf("[PASS] QSA-SHA2-PERF-HMAC-256\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-HMAC-256\n");
		++failed;
	}
	if (measure_hkdf256())
	{
		printf("[PASS] QSA-SHA2-PERF-HKDF-256\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-HKDF-256\n");
		++failed;
	}
	if (measure_pbmac1256())
	{
		printf("[PASS] QSA-SHA2-PERF-PBMAC1-256\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-PBMAC1-256\n");
		++failed;
	}
	if (measure_digest384())
	{
		printf("[PASS] QSA-SHA2-PERF-DIGEST-384\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-DIGEST-384\n");
		++failed;
	}
	if (measure_hmac384())
	{
		printf("[PASS] QSA-SHA2-PERF-HMAC-384\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-HMAC-384\n");
		++failed;
	}
	if (measure_hkdf384())
	{
		printf("[PASS] QSA-SHA2-PERF-HKDF-384\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-HKDF-384\n");
		++failed;
	}
	if (measure_pbmac1384())
	{
		printf("[PASS] QSA-SHA2-PERF-PBMAC1-384\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-PBMAC1-384\n");
		++failed;
	}
	if (measure_digest512())
	{
		printf("[PASS] QSA-SHA2-PERF-DIGEST-512\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-DIGEST-512\n");
		++failed;
	}
	if (measure_hmac512())
	{
		printf("[PASS] QSA-SHA2-PERF-HMAC-512\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-HMAC-512\n");
		++failed;
	}
	if (measure_hkdf512())
	{
		printf("[PASS] QSA-SHA2-PERF-HKDF-512\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-HKDF-512\n");
		++failed;
	}
	if (measure_pbmac1512())
	{
		printf("[PASS] QSA-SHA2-PERF-PBMAC1-512\n");
	}
	else
	{
		printf("[FAIL] QSA-SHA2-PERF-PBMAC1-512\n");
		++failed;
	}
	printf("Summary: %s\n", failed == 0U ? "PASS" : "FAIL");
	return failed == 0U ? 0 : 1;
}
