#include "frodobase_neon.h"

/*! \file frodobase_neon.c
 * \brief Native ARM64 NEON matrix kernels for salted FrodoKEM-SHAKE.
 * \details Streams four public A rows using QSC's paired NEON Keccak states.
 * Eight-lane unsigned multiply-accumulate and pairwise addition compute
 * residues modulo 2^16; both FrodoKEM moduli divide 2^16. Loop bounds and
 * memory addresses depend only on public dimensions and indices. No mutable
 * global state or independent allocation is used. Generated machine code
 * and timing behavior require target-specific qualification.
 */

#if defined(QSC_FRODO_NEON_ENABLED)
#include "intrinsics.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"

/*! \def FRODO_NEON_NBAR
 * \brief Fixed small FrodoKEM matrix dimension.
 */
#define FRODO_NEON_NBAR 8U

/*! \def FRODO_NEON_LANES
 * \brief Number of 16-bit coefficients in a 128-bit NEON vector.
 */
#define FRODO_NEON_LANES 8U

/*! \def FRODO_NEON_SEEDA_SIZE
 * \brief Public matrix seed length in bytes.
 */
#define FRODO_NEON_SEEDA_SIZE 16U

/*! \brief Compute four dot products sharing one input vector.
 * \param n: Public dimension, exactly 640, 976 or 1344; divisible by eight.
 * \param a: Read-only four contiguous vectors of n coefficients each.
 * \param b: Read-only vector of n coefficients.
 * \return Four dot products modulo 2^16 in row order.
 * \note All vector loads remain within the supplied arrays; ordinary
 * uint16_t alignment suffices. Reentrant for independent buffers.
 */
static uint16x4_t frodo_neon_dot4(size_t n, const uint16_t* a, const uint16_t* b)
{
	uint16x8_t acc0;
	uint16x8_t acc1;
	uint16x8_t acc2;
	uint16x8_t acc3;
	uint16x8_t bv;

	acc0 = vdupq_n_u16(0U);
	acc1 = vdupq_n_u16(0U);
	acc2 = vdupq_n_u16(0U);
	acc3 = vdupq_n_u16(0U);

	for (size_t i = 0U; i < n; i += FRODO_NEON_LANES)
	{
		bv = vld1q_u16(b + i);
		acc0 = vmlaq_u16(acc0, vld1q_u16(a + i), bv);
		acc1 = vmlaq_u16(acc1, vld1q_u16(a + n + i), bv);
		acc2 = vmlaq_u16(acc2, vld1q_u16(a + 2U * n + i), bv);
		acc3 = vmlaq_u16(acc3, vld1q_u16(a + 3U * n + i), bv);
	}

	/* Pairwise reductions gather four independent sums without scalar spills. */
	acc0 = vpaddq_u16(acc0, acc1);
	acc2 = vpaddq_u16(acc2, acc3);
	acc0 = vpaddq_u16(acc0, acc2);

	return vpadd_u16(vget_low_u16(acc0), vget_high_u16(acc0));
}

void qsc_frodo_neon_matrix_rows(size_t n, uint16_t* rows, const uint8_t* seed, size_t index)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(rows != NULL);
	QSC_ASSERT(seed != NULL);
	QSC_ASSERT(index <= n - QSC_FRODO_NEON_TILE_ROWS);
	QSC_ASSERT(index % QSC_FRODO_NEON_TILE_ROWS == 0U);

	uint8_t input[QSC_FRODO_NEON_TILE_ROWS][2U + FRODO_NEON_SEEDA_SIZE];

	for (size_t i = 0U; i < QSC_FRODO_NEON_TILE_ROWS; ++i)
	{
		qsc_intutils_le16to8(input[i], (uint16_t)(index + i));
		qsc_memutils_copy(input[i] + 2U, seed, FRODO_NEON_SEEDA_SIZE);
	}

	qsc_shake_128x4((uint8_t*)rows, (uint8_t*)(rows + n), (uint8_t*)(rows + 2U * n), (uint8_t*)(rows + 3U * n),
		n * sizeof(uint16_t), input[0U], input[1U], input[2U], input[3U], sizeof(input[0U]));
}

void qsc_frodo_neon_mul_as(size_t n, uint16_t* e, const uint16_t* st, const uint8_t* seed, uint16_t* rows)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(e != NULL);
	QSC_ASSERT(st != NULL);
	QSC_ASSERT(seed != NULL);
	QSC_ASSERT(rows != NULL);

	uint16x4_t sums;
	uint16_t* dest;

	for (size_t i = 0U; i < n; i += QSC_FRODO_NEON_TILE_ROWS)
	{
		qsc_frodo_neon_matrix_rows(n, rows, seed, i);
		dest = e + i * FRODO_NEON_NBAR;

		for (size_t j = 0U; j < FRODO_NEON_NBAR; ++j)
		{
			sums = frodo_neon_dot4(n, rows, st + j * n);
			dest[j] = (uint16_t)((uint32_t)dest[j] + vget_lane_u16(sums, 0));
			dest[FRODO_NEON_NBAR + j] = (uint16_t)((uint32_t)dest[FRODO_NEON_NBAR + j] + vget_lane_u16(sums, 1));
			dest[2U * FRODO_NEON_NBAR + j] = (uint16_t)((uint32_t)dest[2U * FRODO_NEON_NBAR + j] + vget_lane_u16(sums, 2));
			dest[3U * FRODO_NEON_NBAR + j] = (uint16_t)((uint32_t)dest[3U * FRODO_NEON_NBAR + j] + vget_lane_u16(sums, 3));
		}
	}
}

void qsc_frodo_neon_mul_sa(size_t n, uint16_t* e, const uint16_t* s, const uint8_t* seed, uint16_t* rows)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(e != NULL);
	QSC_ASSERT(s != NULL);
	QSC_ASSERT(seed != NULL);
	QSC_ASSERT(rows != NULL);

	uint16x8_t acc;
	uint16_t s0;
	uint16_t s1;
	uint16_t s2;
	uint16_t s3;
	uint16_t* dest;

	for (size_t i = 0U; i < n; i += QSC_FRODO_NEON_TILE_ROWS)
	{
		qsc_frodo_neon_matrix_rows(n, rows, seed, i);

		for (size_t j = 0U; j < FRODO_NEON_NBAR; ++j)
		{
			dest = e + j * n;
			s0 = s[j * n + i];
			s1 = s[j * n + i + 1U];
			s2 = s[j * n + i + 2U];
			s3 = s[j * n + i + 3U];

			for (size_t k = 0U; k < n; k += FRODO_NEON_LANES)
			{
				acc = vld1q_u16(dest + k);
				acc = vmlaq_n_u16(acc, vld1q_u16(rows + k), s0);
				acc = vmlaq_n_u16(acc, vld1q_u16(rows + n + k), s1);
				acc = vmlaq_n_u16(acc, vld1q_u16(rows + 2U * n + k), s2);
				acc = vmlaq_n_u16(acc, vld1q_u16(rows + 3U * n + k), s3);
				vst1q_u16(dest + k, acc);
			}
		}
	}
}

void qsc_frodo_neon_mul_sb(size_t n, uint16_t* e, const uint16_t* s, const uint16_t* b)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(e != NULL);
	QSC_ASSERT(s != NULL);
	QSC_ASSERT(b != NULL);

	uint16x8_t acc0;
	uint16x8_t acc1;
	uint16x8_t acc2;
	uint16x8_t acc3;
	const uint16_t* src;
	uint16_t* dest;

	for (size_t i = 0U; i < FRODO_NEON_NBAR; ++i)
	{
		dest = e + i * FRODO_NEON_NBAR;
		src = s + i * n;
		acc0 = vld1q_u16(dest);
		acc1 = vdupq_n_u16(0U);
		acc2 = vdupq_n_u16(0U);
		acc3 = vdupq_n_u16(0U);

		for (size_t j = 0U; j < n; j += QSC_FRODO_NEON_TILE_ROWS)
		{
			acc0 = vmlaq_n_u16(acc0, vld1q_u16(b + j * FRODO_NEON_NBAR), src[j]);
			acc1 = vmlaq_n_u16(acc1, vld1q_u16(b + (j + 1U) * FRODO_NEON_NBAR), src[j + 1U]);
			acc2 = vmlaq_n_u16(acc2, vld1q_u16(b + (j + 2U) * FRODO_NEON_NBAR), src[j + 2U]);
			acc3 = vmlaq_n_u16(acc3, vld1q_u16(b + (j + 3U) * FRODO_NEON_NBAR), src[j + 3U]);
		}

		acc0 = vaddq_u16(acc0, acc1);
		acc2 = vaddq_u16(acc2, acc3);
		vst1q_u16(dest, vaddq_u16(acc0, acc2));
	}
}

void qsc_frodo_neon_sub_bs(size_t n, uint16_t* c, const uint16_t* b, const uint16_t* st)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(c != NULL);
	QSC_ASSERT(b != NULL);
	QSC_ASSERT(st != NULL);

	uint16x4_t sums;
	uint16_t* dest;

	for (size_t i = 0U; i < FRODO_NEON_NBAR; ++i)
	{
		for (size_t j = 0U; j < FRODO_NEON_NBAR; j += QSC_FRODO_NEON_TILE_ROWS)
		{
			dest = c + i * FRODO_NEON_NBAR + j;
			sums = frodo_neon_dot4(n, st + j * n, b + i * n);
			vst1_u16(dest, vsub_u16(vld1_u16(dest), sums));
		}
	}
}

#endif
