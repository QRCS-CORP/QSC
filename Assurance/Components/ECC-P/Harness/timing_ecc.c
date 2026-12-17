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

/*! \file functional.c
 * \brief QSA-10A prime-field native regression and synthetic interoperability driver.
 */
#include "ecdhp256.h"
#include "ecdhp384.h"
#include "ecdhp521.h"
#include "ecdsap256.h"
#include "ecdsap384.h"
#include "ecdsap521.h"
#include "eddh25519.h"
#include "eddh448.h"
#include "eddsa25519.h"
#include "eddsa448.h"
#include "memutils.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <Windows.h>
#else
#	include <time.h>
#endif

/*! \brief Number of balanced synthetic fixture pairs per screening test. */
#define QSA_TIMING_PAIRS 512U

/*! \brief Synthetic testing fixture; never use for production keys. */
typedef struct
{
	uint8_t scalar[66U]; /*!< Synthetic scalar or seed, with algorithm-specific length. */
	uint8_t peer[132U]; /*!< Fixed public agreement peer. */
	uint8_t privatekey[114U]; /*!< Prepared signing key when needed. */
} qsa_timing_fixture;

/*! \brief Operation output scratch; never printed or persisted. */
typedef struct
{
	uint8_t bytes[256U]; /*!< Output and key-generation scratch. */
	size_t length; /*!< Output length, where applicable. */
} qsa_timing_output;

/*! \brief Online aggregate timing statistics, without individual samples. */
typedef struct
{
	size_t count; /*!< Number of successful timing observations. */
	double mean; /*!< Running mean duration in nanoseconds. */
	double m2; /*!< Sum of squared deviations from the mean. */
} qsa_timing_stats;

/*! \brief Prepare a valid synthetic fixture outside the measurement window.
 * \param f The caller-owned fixture to prepare; non-null.
 * \param state Non-null caller-owned deterministic fixture generator state.
 * \return True if preparation succeeds.
 */
typedef bool (*qsa_timing_prepare)(qsa_timing_fixture* f, uint64_t* state);

/*! \brief Call a cryptographic API with a synthetic fixture.
 * \param f Non-null read-only fixture.
 * \param out Non-null caller-owned output scratch.
 * \return True if the operation succeeds.
 */
typedef bool (*qsa_timing_operation)(const qsa_timing_fixture* f, qsa_timing_output* out);

/*! \brief Fixed public message for pure signature operations. */
static const uint8_t QSA_TIMING_MESSAGE[7U] = { 0x51U, 0x53U, 0x43U, 0x20U, 0x45U, 0x43U, 0x43U };

/*! \brief Advance a deterministic test fixture generator (not a cryptographic RNG).
 * \param state Non-null, non-zero caller-owned state.
 * \return Next synthetic test word.
 */
static uint64_t qsa_fixture_word(uint64_t* state)
{
	uint64_t x;

	x = *state;
	x ^= x << 13U;
	x ^= x >> 7U;
	x ^= x << 17U;
	*state = x;
	return x;
}

/*! \brief Create synthetic fixture bytes outside timed API calls.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null, non-zero test generator state.
 */
static void qsa_fixture_fill(qsa_timing_fixture* f, uint64_t* state)
{
	size_t i;

	qsc_memutils_clear((uint8_t*)f, sizeof(qsa_timing_fixture));

	for (i = 0U; i < sizeof(f->scalar); ++i)
	{
		f->scalar[i] = (uint8_t)(qsa_fixture_word(state) >> 32U);
	}
}

/*! \brief Read a monotonic wall clock in nanoseconds.
 * \return Timestamp, or a negative value if the clock cannot be read.
 */
static double qsa_time_now(void)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	LARGE_INTEGER freq;
	LARGE_INTEGER value;

	if (QueryPerformanceFrequency(&freq) == 0 || QueryPerformanceCounter(&value) == 0 || freq.QuadPart == 0)
	{
		return -1.0;
	}
	return (double)value.QuadPart * 1000000000.0 / (double)freq.QuadPart;
#else
	struct timespec value;

	if (clock_gettime(CLOCK_MONOTONIC, &value) != 0)
	{
		return -1.0;
	}
	return (double)value.tv_sec * 1000000000.0 + (double)value.tv_nsec;
#endif
}

/*! \brief Update aggregate observations with Welford's method.
 * \param stats Non-null caller-owned statistics.
 * \param duration Nonnegative finite elapsed nanoseconds.
 */
static void qsa_stats_update(qsa_timing_stats* stats, double duration)
{
	double delta;

	++stats->count;
	delta = duration - stats->mean;
	stats->mean += delta / (double)stats->count;
	stats->m2 += delta * (duration - stats->mean);
}

/*! \brief Measure one valid synthetic operation without storing individual timing data.
 * \param fixture Non-null synthetic fixture.
 * \param operation Non-null API adapter.
 * \param stats Non-null aggregate accumulator.
 * \return True for a successful operation and valid monotonic interval.
 */
static bool qsa_observe(const qsa_timing_fixture* fixture, qsa_timing_operation operation, qsa_timing_stats* stats)
{
	qsa_timing_output out = { 0U };
	double start;
	double stop;
	bool res;

	start = qsa_time_now();
	res = operation(fixture, &out);
	stop = qsa_time_now();
	qsc_memutils_secure_erase((uint8_t*)&out, sizeof(out));

	if (res == true && start >= 0.0 && stop > start)
	{
		qsa_stats_update(stats, stop - start);
	}
	else
	{
		res = false;
	}
	return res;
}

/*! \brief Balanced, nonadaptive, synthetic-input timing screening.
 * \param id Stable test identifier, non-null.
 * \param prepare Non-null fixture preparation adapter.
 * \param operation Non-null API adapter.
 * \return True if screening execution completes. A threshold crossing is a review item, not an exploit or proof.
 * \note Single-threaded; no raw observations, fixture values, or timing-selected inputs are retained.
 */
static bool qsa_screen(const char* id, qsa_timing_prepare prepare, qsa_timing_operation operation)
{
	qsa_timing_fixture fixed = { 0U };
	qsa_timing_fixture varying = { 0U };
	qsa_timing_stats first = { 0U };
	qsa_timing_stats second = { 0U };
	qsa_timing_stats warm = { 0U };
	uint64_t fixture_state;
	uint64_t order_state;
	size_t i;
	double denominator;
	double magnitude;
	bool res;

	fixture_state = UINT64_C(0x942FDE1734C685A1);
	order_state = UINT64_C(0x27F4A965873D2E01);
	res = prepare(&fixed, &fixture_state);

	for (i = 0U; i < 8U && res == true; ++i)
	{
		res = prepare(&varying, &fixture_state) && qsa_observe(&fixed, operation, &warm) && qsa_observe(&varying, operation, &warm);
	}

	for (i = 0U; i < QSA_TIMING_PAIRS && res == true; ++i)
	{
		res = prepare(&varying, &fixture_state);

		if (res == true)
		{
			if ((qsa_fixture_word(&order_state) & UINT64_C(1)) == UINT64_C(0))
			{
				res = qsa_observe(&fixed, operation, &first) && qsa_observe(&varying, operation, &second);
			}
			else
			{
				res = qsa_observe(&varying, operation, &second) && qsa_observe(&fixed, operation, &first);
			}
		}
	}

	if (res == true && first.count == QSA_TIMING_PAIRS && second.count == QSA_TIMING_PAIRS)
	{
		denominator = sqrt(first.m2 / ((double)(first.count - 1U) * (double)first.count) + second.m2 / ((double)(second.count - 1U) * (double)second.count));

		if (denominator > 0.0 && isfinite(denominator))
		{
			magnitude = fabs(first.mean - second.mean) / denominator;
			printf("SCREEN %s pairs=%zu disposition=%s\n", id, first.count, magnitude >= 4.5 ? "review_required" : "no_threshold_crossing");
		}
		else
		{
			printf("SCREEN %s pairs=%zu disposition=inconclusive\n", id, first.count);
		}
	}
	else
	{
		res = false;
		printf("FAIL %s fixture or measurement execution\n", id);
	}

	qsc_memutils_secure_erase((uint8_t*)&fixed, sizeof(fixed));
	qsc_memutils_secure_erase((uint8_t*)&varying, sizeof(varying));
	return res;
}

/*! \brief Prepare valid synthetic ECDH-P256-PUBLIC inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdh_p256_public(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 127U;
	f->scalar[31U] |= 1U;
	return true;
}

/*! \brief Execute the ECDH-P256-PUBLIC API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdh_p256_public(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	qsc_p256_public_from_private(out->bytes, f->scalar);
	return true;
}

/*! \brief Run the ECDH-P256-PUBLIC balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdh_p256_public(void)
{
	return qsa_screen("QSA-ECDH-P256-PUBLIC-CT-SCREEN-001", qsa_prepare_ecdh_p256_public, qsa_operation_ecdh_p256_public);
}

/*! \brief Prepare valid synthetic ECDH-P256-AGREE inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdh_p256_agree(qsa_timing_fixture* f, uint64_t* state)
{
	uint8_t peer[32U] = { 0U };

	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 127U;
	f->scalar[31U] |= 1U;
	peer[31U] = 7U;
	qsc_p256_public_from_private(f->peer, peer);
	return true;
}

/*! \brief Execute the ECDH-P256-AGREE API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdh_p256_agree(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_p256_key_exchange(out->bytes, f->peer, f->scalar);
}

/*! \brief Run the ECDH-P256-AGREE balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdh_p256_agree(void)
{
	return qsa_screen("QSA-ECDH-P256-AGREE-CT-SCREEN-001", qsa_prepare_ecdh_p256_agree, qsa_operation_ecdh_p256_agree);
}

/*! \brief Prepare valid synthetic ECDSA-P256-PUBLIC inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdsa_p256_public(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 127U;
	f->scalar[31U] |= 1U;
	return true;
}

/*! \brief Execute the ECDSA-P256-PUBLIC API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdsa_p256_public(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_p256_publickey_from_privatekey(out->bytes, f->scalar) == 0;
}

/*! \brief Run the ECDSA-P256-PUBLIC balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdsa_p256_public(void)
{
	return qsa_screen("QSA-ECDSA-P256-PUBLIC-CT-SCREEN-001", qsa_prepare_ecdsa_p256_public, qsa_operation_ecdsa_p256_public);
}

/*! \brief Prepare valid synthetic ECDSA-P256-SIGN inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdsa_p256_sign(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 127U;
	f->scalar[31U] |= 1U;
	return true;
}

/*! \brief Execute the ECDSA-P256-SIGN API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdsa_p256_sign(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_p256_sign_scalar(out->bytes, &out->length, QSA_TIMING_MESSAGE, sizeof(QSA_TIMING_MESSAGE), f->scalar) == 0 && out->length == 71U;
}

/*! \brief Run the ECDSA-P256-SIGN balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdsa_p256_sign(void)
{
	return qsa_screen("QSA-ECDSA-P256-SIGN-CT-SCREEN-001", qsa_prepare_ecdsa_p256_sign, qsa_operation_ecdsa_p256_sign);
}

/*! \brief Prepare valid synthetic ECDH-P384-PUBLIC inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdh_p384_public(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 127U;
	f->scalar[47U] |= 1U;
	return true;
}

/*! \brief Execute the ECDH-P384-PUBLIC API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdh_p384_public(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	qsc_p384_public_from_private(out->bytes, f->scalar);
	return true;
}

/*! \brief Run the ECDH-P384-PUBLIC balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdh_p384_public(void)
{
	return qsa_screen("QSA-ECDH-P384-PUBLIC-CT-SCREEN-001", qsa_prepare_ecdh_p384_public, qsa_operation_ecdh_p384_public);
}

/*! \brief Prepare valid synthetic ECDH-P384-AGREE inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdh_p384_agree(qsa_timing_fixture* f, uint64_t* state)
{
	uint8_t peer[48U] = { 0U };

	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 127U;
	f->scalar[47U] |= 1U;
	peer[47U] = 7U;
	qsc_p384_public_from_private(f->peer, peer);
	return true;
}

/*! \brief Execute the ECDH-P384-AGREE API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdh_p384_agree(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_p384_key_exchange(out->bytes, f->peer, f->scalar);
}

/*! \brief Run the ECDH-P384-AGREE balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdh_p384_agree(void)
{
	return qsa_screen("QSA-ECDH-P384-AGREE-CT-SCREEN-001", qsa_prepare_ecdh_p384_agree, qsa_operation_ecdh_p384_agree);
}

/*! \brief Prepare valid synthetic ECDSA-P384-PUBLIC inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdsa_p384_public(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 127U;
	f->scalar[47U] |= 1U;
	return true;
}

/*! \brief Execute the ECDSA-P384-PUBLIC API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdsa_p384_public(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_p384_publickey_from_privatekey(out->bytes, f->scalar) == 0;
}

/*! \brief Run the ECDSA-P384-PUBLIC balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdsa_p384_public(void)
{
	return qsa_screen("QSA-ECDSA-P384-PUBLIC-CT-SCREEN-001", qsa_prepare_ecdsa_p384_public, qsa_operation_ecdsa_p384_public);
}

/*! \brief Prepare valid synthetic ECDSA-P384-SIGN inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdsa_p384_sign(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 127U;
	f->scalar[47U] |= 1U;
	return true;
}

/*! \brief Execute the ECDSA-P384-SIGN API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdsa_p384_sign(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_p384_sign_scalar(out->bytes, &out->length, QSA_TIMING_MESSAGE, sizeof(QSA_TIMING_MESSAGE), f->scalar) == 0 && out->length == 103U;
}

/*! \brief Run the ECDSA-P384-SIGN balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdsa_p384_sign(void)
{
	return qsa_screen("QSA-ECDSA-P384-SIGN-CT-SCREEN-001", qsa_prepare_ecdsa_p384_sign, qsa_operation_ecdsa_p384_sign);
}

/*! \brief Prepare valid synthetic ECDH-P521-PUBLIC inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdh_p521_public(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 0U;
	f->scalar[65U] |= 1U;
	return true;
}

/*! \brief Execute the ECDH-P521-PUBLIC API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdh_p521_public(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	qsc_p521_public_from_private(out->bytes, f->scalar);
	return true;
}

/*! \brief Run the ECDH-P521-PUBLIC balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdh_p521_public(void)
{
	return qsa_screen("QSA-ECDH-P521-PUBLIC-CT-SCREEN-001", qsa_prepare_ecdh_p521_public, qsa_operation_ecdh_p521_public);
}

/*! \brief Prepare valid synthetic ECDH-P521-AGREE inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdh_p521_agree(qsa_timing_fixture* f, uint64_t* state)
{
	uint8_t peer[66U] = { 0U };

	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 0U;
	f->scalar[65U] |= 1U;
	peer[65U] = 7U;
	qsc_p521_public_from_private(f->peer, peer);
	return true;
}

/*! \brief Execute the ECDH-P521-AGREE API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdh_p521_agree(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_p521_key_exchange(out->bytes, f->peer, f->scalar);
}

/*! \brief Run the ECDH-P521-AGREE balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdh_p521_agree(void)
{
	return qsa_screen("QSA-ECDH-P521-AGREE-CT-SCREEN-001", qsa_prepare_ecdh_p521_agree, qsa_operation_ecdh_p521_agree);
}

/*! \brief Prepare valid synthetic ECDSA-P521-PUBLIC inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdsa_p521_public(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 0U;
	f->scalar[65U] |= 1U;
	return true;
}

/*! \brief Execute the ECDSA-P521-PUBLIC API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdsa_p521_public(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_p521_publickey_from_privatekey(out->bytes, f->scalar) == 0;
}

/*! \brief Run the ECDSA-P521-PUBLIC balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdsa_p521_public(void)
{
	return qsa_screen("QSA-ECDSA-P521-PUBLIC-CT-SCREEN-001", qsa_prepare_ecdsa_p521_public, qsa_operation_ecdsa_p521_public);
}

/*! \brief Prepare valid synthetic ECDSA-P521-SIGN inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ecdsa_p521_sign(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	f->scalar[0U] &= 0U;
	f->scalar[65U] |= 1U;
	return true;
}

/*! \brief Execute the ECDSA-P521-SIGN API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ecdsa_p521_sign(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_p521_sign_scalar(out->bytes, &out->length, QSA_TIMING_MESSAGE, sizeof(QSA_TIMING_MESSAGE), f->scalar) == 0 && out->length == 139U;
}

/*! \brief Run the ECDSA-P521-SIGN balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ecdsa_p521_sign(void)
{
	return qsa_screen("QSA-ECDSA-P521-SIGN-CT-SCREEN-001", qsa_prepare_ecdsa_p521_sign, qsa_operation_ecdsa_p521_sign);
}

/*! \brief Prepare valid synthetic X25519-PUBLIC inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_x25519_public(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	return true;
}

/*! \brief Execute the X25519-PUBLIC API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_x25519_public(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	qsc_x25519_public_from_private(out->bytes, f->scalar);
	return true;
}

/*! \brief Run the X25519-PUBLIC balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_x25519_public(void)
{
	return qsa_screen("QSA-X25519-PUBLIC-CT-SCREEN-001", qsa_prepare_x25519_public, qsa_operation_x25519_public);
}

/*! \brief Prepare valid synthetic X25519-AGREE inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_x25519_agree(qsa_timing_fixture* f, uint64_t* state)
{
	uint8_t peer[32U] = { 0U };

	qsa_fixture_fill(f, state);
	peer[0U] = 7U;
	qsc_x25519_public_from_private(f->peer, peer);
	return true;
}

/*! \brief Execute the X25519-AGREE API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_x25519_agree(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_x25519_key_exchange(out->bytes, f->peer, f->scalar);
}

/*! \brief Run the X25519-AGREE balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_x25519_agree(void)
{
	return qsa_screen("QSA-X25519-AGREE-CT-SCREEN-001", qsa_prepare_x25519_agree, qsa_operation_x25519_agree);
}

/*! \brief Prepare valid synthetic ED25519-KEYGEN inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ed25519_keygen(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	return true;
}

/*! \brief Execute the ED25519-KEYGEN API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ed25519_keygen(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	qsc_ed25519_generate_seeded_keypair(out->bytes, out->bytes + 32U, f->scalar);
	return true;
}

/*! \brief Run the ED25519-KEYGEN balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ed25519_keygen(void)
{
	return qsa_screen("QSA-ED25519-KEYGEN-CT-SCREEN-001", qsa_prepare_ed25519_keygen, qsa_operation_ed25519_keygen);
}

/*! \brief Prepare valid synthetic ED25519-SIGN inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ed25519_sign(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	qsc_ed25519_generate_seeded_keypair(f->peer, f->privatekey, f->scalar);
	return true;
}

/*! \brief Execute the ED25519-SIGN API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ed25519_sign(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_ed25519_sign(out->bytes, &out->length, QSA_TIMING_MESSAGE, sizeof(QSA_TIMING_MESSAGE), f->privatekey) == true && out->length == 71U;
}

/*! \brief Run the ED25519-SIGN balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ed25519_sign(void)
{
	return qsa_screen("QSA-ED25519-SIGN-CT-SCREEN-001", qsa_prepare_ed25519_sign, qsa_operation_ed25519_sign);
}

/*! \brief Prepare valid synthetic X448-PUBLIC inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_x448_public(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	return true;
}

/*! \brief Execute the X448-PUBLIC API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_x448_public(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	qsc_x448_public_from_private(out->bytes, f->scalar);
	return true;
}

/*! \brief Run the X448-PUBLIC balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_x448_public(void)
{
	return qsa_screen("QSA-X448-PUBLIC-CT-SCREEN-001", qsa_prepare_x448_public, qsa_operation_x448_public);
}

/*! \brief Prepare valid synthetic X448-AGREE inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_x448_agree(qsa_timing_fixture* f, uint64_t* state)
{
	uint8_t peer[56U] = { 0U };

	qsa_fixture_fill(f, state);
	peer[0U] = 7U;
	qsc_x448_public_from_private(f->peer, peer);
	return true;
}

/*! \brief Execute the X448-AGREE API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_x448_agree(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_x448_key_exchange(out->bytes, f->peer, f->scalar);
}

/*! \brief Run the X448-AGREE balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_x448_agree(void)
{
	return qsa_screen("QSA-X448-AGREE-CT-SCREEN-001", qsa_prepare_x448_agree, qsa_operation_x448_agree);
}

/*! \brief Prepare valid synthetic ED448-KEYGEN inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ed448_keygen(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	return true;
}

/*! \brief Execute the ED448-KEYGEN API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ed448_keygen(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	qsc_ed448_generate_seeded_keypair(out->bytes, out->bytes + 57U, f->scalar);
	return true;
}

/*! \brief Run the ED448-KEYGEN balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ed448_keygen(void)
{
	return qsa_screen("QSA-ED448-KEYGEN-CT-SCREEN-001", qsa_prepare_ed448_keygen, qsa_operation_ed448_keygen);
}

/*! \brief Prepare valid synthetic ED448-SIGN inputs outside the timed interval.
 * \param f Non-null caller-owned fixture.
 * \param state Non-null test generator state.
 * \return True on completion.
 */
static bool qsa_prepare_ed448_sign(qsa_timing_fixture* f, uint64_t* state)
{
	qsa_fixture_fill(f, state);
	qsc_ed448_generate_seeded_keypair(f->peer, f->privatekey, f->scalar);
	return true;
}

/*! \brief Execute the ED448-SIGN API operation.
 * \param f Non-null prepared synthetic fixture.
 * \param out Non-null caller-owned scratch buffer.
 * \return True when the API completes successfully.
 */
static bool qsa_operation_ed448_sign(const qsa_timing_fixture* f, qsa_timing_output* out)
{
	return qsc_ed448_sign(out->bytes, &out->length, QSA_TIMING_MESSAGE, sizeof(QSA_TIMING_MESSAGE), f->privatekey) == true && out->length == 121U;
}

/*! \brief Run the ED448-SIGN balanced timing screen.
 * \return True if screening executes to completion.
 */
static bool qsa_test_ed448_sign(void)
{
	return qsa_screen("QSA-ED448-SIGN-CT-SCREEN-001", qsa_prepare_ed448_sign, qsa_operation_ed448_sign);
}

/*! \brief Execute each named synthetic timing screen sequentially.
 * \return EXIT_SUCCESS when every screen executes; findings are separately classified.
 */
int main(void)
{
	size_t failed;

	failed = 0U;
	printf("QSA-10A/B synthetic timing screening; not a noninterference proof\n");

	if (qsa_test_ecdh_p256_public() == false)
	{
		++failed;
	}

	if (qsa_test_ecdh_p256_agree() == false)
	{
		++failed;
	}

	if (qsa_test_ecdsa_p256_public() == false)
	{
		++failed;
	}

	if (qsa_test_ecdsa_p256_sign() == false)
	{
		++failed;
	}

	if (qsa_test_ecdh_p384_public() == false)
	{
		++failed;
	}

	if (qsa_test_ecdh_p384_agree() == false)
	{
		++failed;
	}

	if (qsa_test_ecdsa_p384_public() == false)
	{
		++failed;
	}

	if (qsa_test_ecdsa_p384_sign() == false)
	{
		++failed;
	}

	if (qsa_test_ecdh_p521_public() == false)
	{
		++failed;
	}

	if (qsa_test_ecdh_p521_agree() == false)
	{
		++failed;
	}

	if (qsa_test_ecdsa_p521_public() == false)
	{
		++failed;
	}

	if (qsa_test_ecdsa_p521_sign() == false)
	{
		++failed;
	}

	if (qsa_test_x25519_public() == false)
	{
		++failed;
	}

	if (qsa_test_x25519_agree() == false)
	{
		++failed;
	}

	if (qsa_test_ed25519_keygen() == false)
	{
		++failed;
	}

	if (qsa_test_ed25519_sign() == false)
	{
		++failed;
	}

	if (qsa_test_x448_public() == false)
	{
		++failed;
	}

	if (qsa_test_x448_agree() == false)
	{
		++failed;
	}

	if (qsa_test_ed448_keygen() == false)
	{
		++failed;
	}

	if (qsa_test_ed448_sign() == false)
	{
		++failed;
	}

	printf("SUMMARY %zu execution failures\n", failed);
	return failed == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
}
