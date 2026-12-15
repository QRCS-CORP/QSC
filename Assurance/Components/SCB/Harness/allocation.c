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

/*! \file allocation.c
 * \brief Hosted Linux link-wrap test of SCB allocation failure and cleanup contracts.
 * \details Synthetic public seed; bounded work; no shared contexts. The GNU linker
 * wrappers observe only allocations through the QSC allocation API in this harness.
 */
#include "scb.h"
#include "memutils.h"
#include <stdio.h>
#include <stdlib.h>

/*! \brief Number of requested QSC allocations in the current test. */
static size_t scb_requests;
/*! \brief Public allocation ordinal to fail, zero for none. */
static size_t scb_fail_at;
/*! \brief Number of live wrapped allocations. */
static size_t scb_live;
/*! \brief Total bytes currently live. */
static size_t scb_bytes;
/*! \brief Peak live wrapped bytes. */
static size_t scb_peak;
/*! \brief Whether cleanup observed erased memory workspace. */
static bool scb_erased;
/*! \brief Pointer to the owned work-buffer allocation, or NULL. */
static void* scb_workspace;
/*! \brief Pointer to the owned index-table allocation, or NULL. */
static void* scb_indices;
/*! \brief Size of the work-buffer allocation. */
static size_t scb_worksize;
/*! \brief Size of the index allocation. */
static size_t scb_indexsize;

/*! \brief Real QSC allocation API resolved by the GNU linker.
 * \param length: Requested bytes.
 * \return Owned allocation or NULL on failure.
 */
void* __real_qsc_memutils_malloc(size_t length);
/*! \brief Real QSC deallocation API resolved by the GNU linker.
 * \param block: Owned QSC allocation, released by this call.
 */
void __real_qsc_memutils_alloc_free(void* block);

/*! \brief Intercept QSC allocation with a public fail ordinal and accounting.
 * \param length: Requested bytes, at most the bounded harness workspace.
 * \return Owned QSC allocation or NULL on injected/actual failure.
 * \note Single-threaded qualification only.
 */
void* __wrap_qsc_memutils_malloc(size_t length)
{
	void* ptr;

	++scb_requests;
	if (scb_requests == scb_fail_at)
	{
		return NULL;
	}
	ptr = __real_qsc_memutils_malloc(length);
	if (ptr != NULL)
	{
		if (scb_workspace == NULL)
		{
			scb_workspace = ptr;
			scb_worksize = length;
		}
		else if (scb_indices == NULL)
		{
			scb_indices = ptr;
			scb_indexsize = length;
		}
		else
		{
			abort();
		}
		++scb_live;
		scb_bytes += length;
		if (scb_bytes > scb_peak)
		{
			scb_peak = scb_bytes;
		}
	}
	return ptr;
}

/*! \brief Check workspace erasure immediately before releasing a QSC allocation.
 * \param block: Owned allocation returned by the wrapped API.
 * \note Single-threaded; does not read released memory.
 */
void __wrap_qsc_memutils_alloc_free(void* block)
{
	if (block == scb_workspace && block != NULL)
	{
		const uint8_t* bytes = (const uint8_t*)block;
		scb_erased = true;
		for (size_t i = 0U; i < scb_worksize; ++i)
		{
			if (bytes[i] != 0U)
			{
				scb_erased = false;
			}
		}
		scb_bytes -= scb_worksize;
		scb_workspace = NULL;
	}
	else if (block == scb_indices && block != NULL)
	{
		scb_bytes -= scb_indexsize;
		scb_indices = NULL;
	}
	else
	{
		abort();
	}
	--scb_live;
	__real_qsc_memutils_alloc_free(block);
}

/*! \brief Execute one bounded public allocation scenario.
 * \param fail_at: One-based failure ordinal, zero for normal execution.
 * \param cpu: Public CPU iterations, one or two.
 * \return True for expected return, output preservation on failure, cleanup and accounting.
 */
static bool scb_allocation_case(size_t fail_at, size_t cpu)
{
	const uint8_t seed[32U] = { 1U };
	qsc_scb_state ctx = { 0U };
	uint8_t output[32U];
	uint8_t expected[32U];
	uint8_t initial[32U];
	bool status;
	bool res;

	scb_requests = 0U;
	scb_fail_at = fail_at;
	scb_live = 0U;
	scb_bytes = 0U;
	scb_peak = 0U;
	scb_erased = false;
	for (size_t i = 0U; i < sizeof(output); ++i)
	{
		output[i] = 0xA5U;
	}
	qsc_memutils_copy(expected, output, sizeof(expected));
	qsc_scb_initialize(&ctx, seed, sizeof(seed), NULL, 0U, cpu, 1U);
	qsc_memutils_copy(initial, ctx.ckey, sizeof(initial));
	status = qsc_scb_generate(&ctx, output, sizeof(output));
	res = status == (fail_at == 0U) && scb_live == 0U && scb_bytes == 0U && scb_workspace == NULL && scb_indices == NULL;
	if (fail_at != 0U)
	{
		res = res && scb_requests == fail_at && qsc_memutils_are_equal(output, expected, sizeof(output));
		if (fail_at <= 2U)
		{
			res = res && qsc_memutils_are_equal(initial, ctx.ckey, sizeof(initial));
		}
	}
	else
	{
		res = res && scb_requests == 1U + cpu;
	}
	if (fail_at == 1U)
	{
		res = res && scb_peak == 0U;
	}
	else if (fail_at == 2U)
	{
		res = res && scb_peak == QSC_SCB_MEMORY_COST_SIZE && scb_erased;
	}
	else
	{
		res = res && scb_peak == QSC_SCB_MEMORY_COST_SIZE + (QSC_SCB_MEMORY_COST_SIZE / QSC_MEMUTILS_CACHE_LINE_SIZE) * sizeof(size_t) && scb_erased;
	}
	printf("allocation fail_at=%zu cpu=%zu requests=%zu peak_bytes=%zu erased=%u state_unchanged=%u\n", fail_at, cpu, scb_requests, scb_peak, (unsigned int)scb_erased, (unsigned int)qsc_memutils_are_equal(initial, ctx.ckey, sizeof(initial)));
	qsc_scb_dispose(&ctx);
	return res;
}

/*! \brief Normal allocation, workspace erasure and peak accounting.
 * \return True on expected bounded success.
 */
static bool scb_allocation_success(void)
{
	return scb_allocation_case(0U, 2U);
}

/*! \brief Initial workspace allocation rejection.
 * \return True if rejected with untouched output and no live allocation.
 */
static bool scb_workspace_failure(void)
{
	return scb_allocation_case(1U, 1U);
}

/*! \brief First traversal index allocation rejection.
 * \return True if rejected with erased workspace and untouched output.
 */
static bool scb_index_failure(void)
{
	return scb_allocation_case(2U, 1U);
}

/*! \brief Late index allocation rejection after one completed iteration.
 * \return True if output remains untouched and workspace is erased; state may have advanced.
 */
static bool scb_late_failure(void)
{
	return scb_allocation_case(3U, 2U);
}

/*! \brief Standalone named fault-injection test driver.
 * \return Zero if all four cases pass, nonzero otherwise.
 */
int main(void)
{
	unsigned int failed = 0U;
	puts("QRCS SCB allocation and cleanup qualification");
	if (scb_allocation_success())
	{
		puts("[PASS] QSA-SCB-MEM-001 Normal resource accounting and erasure");
	}
	else
	{
		puts("[FAIL] QSA-SCB-MEM-001 Peak bytes, success or workspace cleanup mismatch");
		++failed;
	}
	if (scb_workspace_failure())
	{
		puts("[PASS] QSA-SCB-MEM-002 Workspace allocation rejection");
	}
	else
	{
		puts("[FAIL] QSA-SCB-MEM-002 Initial allocation failure contract mismatch");
		++failed;
	}
	if (scb_index_failure())
	{
		puts("[PASS] QSA-SCB-MEM-003 Index allocation rejection and cleanup");
	}
	else
	{
		puts("[FAIL] QSA-SCB-MEM-003 Index allocation failure contract mismatch");
		++failed;
	}
	if (scb_late_failure())
	{
		puts("[PASS] QSA-SCB-MEM-004 Later allocation rejection and cleanup");
	}
	else
	{
		puts("[FAIL] QSA-SCB-MEM-004 Later allocation failure contract mismatch");
		++failed;
	}
	printf("Summary: %u passed, %u failed\n", 4U - failed, failed);
	return failed == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
}
