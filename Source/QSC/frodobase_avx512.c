#include "frodobase_avx512.h"

#if defined(QSC_FRODO_AVX512_ENABLED)
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include <immintrin.h>

/*! \file frodobase_avx512.c
 * \brief Native AVX512 matrix kernels for salted FrodoKEM-SHAKE.
 * \details Streams eight public A rows and computes products in the ring
 * Z/(2^16). Both supported moduli divide 2^16, so low-word multiplication
 * and wrapping vector addition preserve the final FrodoKEM coefficients.
 * The loop bounds and memory addresses depend only on public dimensions and
 * indices. No mutable global state or independent heap allocation is used.
 */

/*! \def FRODO_AVX512_NBAR
 * \brief Fixed FrodoKEM small matrix dimension.
 */
#define FRODO_AVX512_NBAR 8U

/*! \def FRODO_AVX512_LANES
 * \brief Number of 16-bit coefficients in an AVX512 vector.
 */
#define FRODO_AVX512_LANES 32U

/*! \def FRODO_AVX512_SEEDA_SIZE
 * \brief Public matrix seed length in bytes.
 */
#define FRODO_AVX512_SEEDA_SIZE 16U

/*! \def FRODO_AVX512_TAIL_MASK
 * \brief Mask of the 16 valid coefficients in the final FrodoKEM-976 vector.
 */
#define FRODO_AVX512_TAIL_MASK 0x0000FFFFU

/*! \brief Fold a 512-bit accumulator into 16 modular coefficient sums.
 * \param a: Thirty-two accumulated 16-bit lanes.
 * \return Sixteen sums modulo 2^16.
 */
static __m256i frodo_avx512_fold(__m512i a)
{
	return _mm256_add_epi16(_mm512_castsi512_si256(a), _mm512_extracti64x4_epi64(a, 1));
}

/*! \brief Reduce four accumulators to four independent dot products.
 * \param a0: First 32-lane modular accumulator.
 * \param a1: Second 32-lane modular accumulator.
 * \param a2: Third 32-lane modular accumulator.
 * \param a3: Fourth 32-lane modular accumulator.
 * \return Four dot products modulo 2^16 in the low four 16-bit lanes.
 */
static __m128i frodo_avx512_reduce4(__m512i a0, __m512i a1, __m512i a2, __m512i a3)
{
	__m256i t0;
	__m256i t1;

	t0 = _mm256_hadd_epi16(frodo_avx512_fold(a0), frodo_avx512_fold(a1));
	t1 = _mm256_hadd_epi16(frodo_avx512_fold(a2), frodo_avx512_fold(a3));
	t0 = _mm256_hadd_epi16(t0, t1);
	t0 = _mm256_hadd_epi16(t0, t0);

	return _mm_add_epi16(_mm256_castsi256_si128(t0), _mm256_extracti128_si256(t0, 1));
}

/*! \brief Compute eight dot products sharing one input vector.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param a: Read-only eight contiguous vectors of n uint16_t coefficients each.
 * \param b: Read-only vector of n uint16_t coefficients.
 * \return Eight dot products modulo 2^16 in the eight 16-bit lanes.
 * \note Unaligned loads require no padding. Only the public dimension can
 * select the masked 16-coefficient tail.
 */
static __m128i frodo_avx512_dot8(size_t n, const uint16_t* a, const uint16_t* b)
{
	const size_t full = n - n % FRODO_AVX512_LANES;
	__m512i acc0;
	__m512i acc1;
	__m512i acc2;
	__m512i acc3;
	__m512i acc4;
	__m512i acc5;
	__m512i acc6;
	__m512i acc7;
	__m512i bv;
	__m128i lo;
	__m128i hi;

	acc0 = _mm512_setzero_si512();
	acc1 = _mm512_setzero_si512();
	acc2 = _mm512_setzero_si512();
	acc3 = _mm512_setzero_si512();
	acc4 = _mm512_setzero_si512();
	acc5 = _mm512_setzero_si512();
	acc6 = _mm512_setzero_si512();
	acc7 = _mm512_setzero_si512();

	for (size_t i = 0U; i < full; i += FRODO_AVX512_LANES)
	{
		bv = _mm512_loadu_si512(b + i);
		acc0 = _mm512_add_epi16(acc0, _mm512_mullo_epi16(_mm512_loadu_si512(a + i), bv));
		acc1 = _mm512_add_epi16(acc1, _mm512_mullo_epi16(_mm512_loadu_si512(a + n + i), bv));
		acc2 = _mm512_add_epi16(acc2, _mm512_mullo_epi16(_mm512_loadu_si512(a + 2U * n + i), bv));
		acc3 = _mm512_add_epi16(acc3, _mm512_mullo_epi16(_mm512_loadu_si512(a + 3U * n + i), bv));
		acc4 = _mm512_add_epi16(acc4, _mm512_mullo_epi16(_mm512_loadu_si512(a + 4U * n + i), bv));
		acc5 = _mm512_add_epi16(acc5, _mm512_mullo_epi16(_mm512_loadu_si512(a + 5U * n + i), bv));
		acc6 = _mm512_add_epi16(acc6, _mm512_mullo_epi16(_mm512_loadu_si512(a + 6U * n + i), bv));
		acc7 = _mm512_add_epi16(acc7, _mm512_mullo_epi16(_mm512_loadu_si512(a + 7U * n + i), bv));
	}

	if (full != n)
	{
		bv = _mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, b + full);
		acc0 = _mm512_add_epi16(acc0, _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, a + full), bv));
		acc1 = _mm512_add_epi16(acc1, _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, a + n + full), bv));
		acc2 = _mm512_add_epi16(acc2, _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, a + 2U * n + full), bv));
		acc3 = _mm512_add_epi16(acc3, _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, a + 3U * n + full), bv));
		acc4 = _mm512_add_epi16(acc4, _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, a + 4U * n + full), bv));
		acc5 = _mm512_add_epi16(acc5, _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, a + 5U * n + full), bv));
		acc6 = _mm512_add_epi16(acc6, _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, a + 6U * n + full), bv));
		acc7 = _mm512_add_epi16(acc7, _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, a + 7U * n + full), bv));
	}

	lo = frodo_avx512_reduce4(acc0, acc1, acc2, acc3);
	hi = frodo_avx512_reduce4(acc4, acc5, acc6, acc7);

	return _mm_unpacklo_epi64(lo, hi);
}

/*! \brief Generate consecutive rows with eight-way SHAKE128.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param rows: Caller-owned array of 8 * n coefficients.
 * \param seed: Read-only 16-byte public matrix seed.
 * \param index: Public first row, a multiple of eight and at most n - 8.
 * \note Little-endian native words are the FrodoKEM coefficient encoding.
 * No secret data is absorbed. Reentrant for disjoint buffers.
 */
void qsc_frodo_avx512_matrix_rows(size_t n, uint16_t* rows, const uint8_t* seed, size_t index)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(rows != NULL);
	QSC_ASSERT(seed != NULL);
	QSC_ASSERT(index <= n - QSC_FRODO_AVX512_TILE_ROWS);
	QSC_ASSERT(index % QSC_FRODO_AVX512_TILE_ROWS == 0U);

	uint8_t input[QSC_FRODO_AVX512_TILE_ROWS][2U + FRODO_AVX512_SEEDA_SIZE];

	for (size_t i = 0U; i < QSC_FRODO_AVX512_TILE_ROWS; ++i)
	{
		qsc_intutils_le16to8(input[i], (uint16_t)(index + i));
		qsc_memutils_copy(input[i] + 2U, seed, FRODO_AVX512_SEEDA_SIZE);
	}

	qsc_shake_128x8((uint8_t*)rows, (uint8_t*)(rows + n), (uint8_t*)(rows + 2U * n), (uint8_t*)(rows + 3U * n),
		(uint8_t*)(rows + 4U * n), (uint8_t*)(rows + 5U * n), (uint8_t*)(rows + 6U * n), (uint8_t*)(rows + 7U * n),
		n * sizeof(uint16_t), input[0U], input[1U], input[2U], input[3U], input[4U], input[5U], input[6U], input[7U], sizeof(input[0U]));
}

/*! \brief Accumulate A*S into the row-major error matrix E.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param e: In/out n-by-8 matrix of 8 * n coefficients.
 * \param st: Read-only transposed 8-by-n matrix of 8 * n coefficients.
 * \param seed: Read-only 16-byte public matrix seed.
 * \param rows: Caller-owned scratch of 8 * n coefficients.
 * \note Only public row indices govern SHAKE generation. All coefficient
 * arithmetic wraps modulo 2^16. Buffers must be disjoint.
 */
void qsc_frodo_avx512_mul_as(size_t n, uint16_t* e, const uint16_t* st, const uint8_t* seed, uint16_t* rows)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(e != NULL);
	QSC_ASSERT(st != NULL);
	QSC_ASSERT(seed != NULL);
	QSC_ASSERT(rows != NULL);

	__m128i sums;
	uint16_t* dest;

	for (size_t i = 0U; i < n; i += QSC_FRODO_AVX512_TILE_ROWS)
	{
		qsc_frodo_avx512_matrix_rows(n, rows, seed, i);
		dest = e + i * FRODO_AVX512_NBAR;

		for (size_t j = 0U; j < FRODO_AVX512_NBAR; ++j)
		{
			sums = frodo_avx512_dot8(n, rows, st + j * n);
			dest[j] = (uint16_t)((uint32_t)dest[j] + (uint32_t)_mm_extract_epi16(sums, 0));
			dest[FRODO_AVX512_NBAR + j] = (uint16_t)((uint32_t)dest[FRODO_AVX512_NBAR + j] + (uint32_t)_mm_extract_epi16(sums, 1));
			dest[2U * FRODO_AVX512_NBAR + j] = (uint16_t)((uint32_t)dest[2U * FRODO_AVX512_NBAR + j] + (uint32_t)_mm_extract_epi16(sums, 2));
			dest[3U * FRODO_AVX512_NBAR + j] = (uint16_t)((uint32_t)dest[3U * FRODO_AVX512_NBAR + j] + (uint32_t)_mm_extract_epi16(sums, 3));
			dest[4U * FRODO_AVX512_NBAR + j] = (uint16_t)((uint32_t)dest[4U * FRODO_AVX512_NBAR + j] + (uint32_t)_mm_extract_epi16(sums, 4));
			dest[5U * FRODO_AVX512_NBAR + j] = (uint16_t)((uint32_t)dest[5U * FRODO_AVX512_NBAR + j] + (uint32_t)_mm_extract_epi16(sums, 5));
			dest[6U * FRODO_AVX512_NBAR + j] = (uint16_t)((uint32_t)dest[6U * FRODO_AVX512_NBAR + j] + (uint32_t)_mm_extract_epi16(sums, 6));
			dest[7U * FRODO_AVX512_NBAR + j] = (uint16_t)((uint32_t)dest[7U * FRODO_AVX512_NBAR + j] + (uint32_t)_mm_extract_epi16(sums, 7));
		}
	}
}

/*! \brief Accumulate S'*A into the row-major error matrix E'.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param e: In/out 8-by-n matrix of 8 * n coefficients.
 * \param s: Read-only 8-by-n matrix of 8 * n coefficients.
 * \param seed: Read-only 16-byte public matrix seed.
 * \param rows: Caller-owned scratch of 8 * n coefficients.
 * \note Eight products share one read and write of the destination vector.
 * Buffers must be disjoint. The coefficient arithmetic wraps modulo 2^16.
 */
void qsc_frodo_avx512_mul_sa(size_t n, uint16_t* e, const uint16_t* s, const uint8_t* seed, uint16_t* rows)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(e != NULL);
	QSC_ASSERT(s != NULL);
	QSC_ASSERT(seed != NULL);
	QSC_ASSERT(rows != NULL);

	const size_t full = n - n % FRODO_AVX512_LANES;
	__m512i s0;
	__m512i s1;
	__m512i s2;
	__m512i s3;
	__m512i s4;
	__m512i s5;
	__m512i s6;
	__m512i s7;
	__m512i t0;
	__m512i t1;
	uint16_t* dest;

	for (size_t i = 0U; i < n; i += QSC_FRODO_AVX512_TILE_ROWS)
	{
		qsc_frodo_avx512_matrix_rows(n, rows, seed, i);

		for (size_t j = 0U; j < FRODO_AVX512_NBAR; ++j)
		{
			dest = e + j * n;
			/* Broadcast low words without out-of-range signed conversions. */
			s0 = _mm512_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i]));
			s1 = _mm512_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i + 1U]));
			s2 = _mm512_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i + 2U]));
			s3 = _mm512_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i + 3U]));
			s4 = _mm512_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i + 4U]));
			s5 = _mm512_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i + 5U]));
			s6 = _mm512_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i + 6U]));
			s7 = _mm512_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i + 7U]));

			for (size_t k = 0U; k < full; k += FRODO_AVX512_LANES)
			{
				t0 = _mm512_mullo_epi16(_mm512_loadu_si512(rows + k), s0);
				t1 = _mm512_mullo_epi16(_mm512_loadu_si512(rows + n + k), s1);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_loadu_si512(rows + 2U * n + k), s2);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_loadu_si512(rows + 3U * n + k), s3);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_loadu_si512(rows + 4U * n + k), s4);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_loadu_si512(rows + 5U * n + k), s5);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_loadu_si512(rows + 6U * n + k), s6);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_loadu_si512(rows + 7U * n + k), s7);
				t0 = _mm512_add_epi16(t0, t1);
				t0 = _mm512_add_epi16(t0, _mm512_loadu_si512(dest + k));
				_mm512_storeu_si512(dest + k, t0);
			}

			if (full != n)
			{
				t0 = _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, rows + full), s0);
				t1 = _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, rows + n + full), s1);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, rows + 2U * n + full), s2);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, rows + 3U * n + full), s3);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, rows + 4U * n + full), s4);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, rows + 5U * n + full), s5);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, rows + 6U * n + full), s6);
				t0 = _mm512_add_epi16(t0, t1);
				t1 = _mm512_mullo_epi16(_mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, rows + 7U * n + full), s7);
				t0 = _mm512_add_epi16(t0, t1);
				t0 = _mm512_add_epi16(t0, _mm512_maskz_loadu_epi16(FRODO_AVX512_TAIL_MASK, dest + full));
				_mm512_mask_storeu_epi16(dest + full, FRODO_AVX512_TAIL_MASK, t0);
			}
		}
	}
}

/*! \brief Accumulate S'*B into a small 8-by-8 error matrix.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param e: In/out 64 row-major coefficients.
 * \param s: Read-only 8-by-n secret matrix of 8 * n coefficients.
 * \param b: Read-only n-by-8 public-key matrix of 8 * n coefficients.
 * \note The four quarters of the accumulator handle adjacent B rows.
 * All buffers are disjoint and the coefficient arithmetic wraps modulo 2^16.
 */
void qsc_frodo_avx512_mul_sb(size_t n, uint16_t* e, const uint16_t* s, const uint16_t* b)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(e != NULL);
	QSC_ASSERT(s != NULL);
	QSC_ASSERT(b != NULL);

	const __m512i indices = _mm512_set_epi64(0x0003000300030003LL, 0x0003000300030003LL,
		0x0002000200020002LL, 0x0002000200020002LL, 0x0001000100010001LL, 0x0001000100010001LL, 0LL, 0LL);
	__m512i acc;
	__m512i scalars;
	__m256i halves;
	__m128i sum;
	uint16_t* dest;

	for (size_t i = 0U; i < FRODO_AVX512_NBAR; ++i)
	{
		acc = _mm512_setzero_si512();

		for (size_t j = 0U; j < n; j += 4U)
		{
			/* Repeat four adjacent secret words across the four public B rows. */
			scalars = _mm512_broadcastq_epi64(_mm_loadl_epi64((const __m128i*)(s + i * n + j)));
			scalars = _mm512_permutexvar_epi16(indices, scalars);
			acc = _mm512_add_epi16(acc, _mm512_mullo_epi16(_mm512_loadu_si512(b + j * FRODO_AVX512_NBAR), scalars));
		}

		dest = e + i * FRODO_AVX512_NBAR;
		halves = frodo_avx512_fold(acc);
		sum = _mm_add_epi16(_mm256_castsi256_si128(halves), _mm256_extracti128_si256(halves, 1));
		sum = _mm_add_epi16(sum, _mm_loadu_si128((const __m128i*)dest));
		_mm_storeu_si128((__m128i*)dest, sum);
	}
}

/*! \brief Subtract B'*S from the decoded small ciphertext matrix.
 * \param n: Public dimension, exactly 640, 976 or 1344.
 * \param c: In/out 64 row-major coefficients.
 * \param b: Read-only 8-by-n ciphertext matrix of 8 * n coefficients.
 * \param st: Read-only transposed 8-by-n secret matrix of 8 * n coefficients.
 * \note Eight columns share the same ciphertext row. Buffers must be disjoint.
 */
void qsc_frodo_avx512_sub_bs(size_t n, uint16_t* c, const uint16_t* b, const uint16_t* st)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(c != NULL);
	QSC_ASSERT(b != NULL);
	QSC_ASSERT(st != NULL);

	__m128i sums;
	uint16_t* dest;

	for (size_t i = 0U; i < FRODO_AVX512_NBAR; ++i)
	{
		dest = c + i * FRODO_AVX512_NBAR;
		sums = frodo_avx512_dot8(n, st, b + i * n);
		sums = _mm_sub_epi16(_mm_loadu_si128((const __m128i*)dest), sums);
		_mm_storeu_si128((__m128i*)dest, sums);
	}
}

#endif
