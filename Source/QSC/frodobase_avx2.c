#include "frodobase_avx2.h"

#if defined(QSC_FRODO_AVX2_ENABLED)
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include <immintrin.h>

/*! \def FRODO_AVX2_NBAR
 * \brief Fixed FrodoKEM small matrix dimension.
 */
#define FRODO_AVX2_NBAR 8U

/*! \def FRODO_AVX2_LANES
 * \brief Number of 16-bit coefficients in an AVX2 vector.
 */
#define FRODO_AVX2_LANES 16U

/*! \def FRODO_AVX2_SEEDA_SIZE
 * \brief Public matrix seed length in bytes.
 */
#define FRODO_AVX2_SEEDA_SIZE 16U

/*! \brief Compute four dot products sharing one input vector.
 * \param n: Public dimension, exactly 640, 976 or 1344; divisible by 16.
 * \param a: Read-only four contiguous vectors of n uint16_t coefficients each.
 * \param b: Read-only vector of n uint16_t coefficients.
 * \return Four dot products modulo 2^16 in the low four 16-bit lanes.
 * \note All loads are unaligned and entirely within the input arrays.
 */
static __m128i frodo_avx2_dot4(size_t n, const uint16_t* a, const uint16_t* b)
{
	__m256i acc0;
	__m256i acc1;
	__m256i acc2;
	__m256i acc3;
	__m256i bv;
	__m256i t0;
	__m256i t1;

	acc0 = _mm256_setzero_si256();
	acc1 = _mm256_setzero_si256();
	acc2 = _mm256_setzero_si256();
	acc3 = _mm256_setzero_si256();

	for (size_t i = 0U; i < n; i += FRODO_AVX2_LANES)
	{
		bv = _mm256_loadu_si256((const __m256i*)(b + i));
		acc0 = _mm256_add_epi16(acc0, _mm256_mullo_epi16(_mm256_loadu_si256((const __m256i*)(a + i)), bv));
		acc1 = _mm256_add_epi16(acc1, _mm256_mullo_epi16(_mm256_loadu_si256((const __m256i*)(a + n + i)), bv));
		acc2 = _mm256_add_epi16(acc2, _mm256_mullo_epi16(_mm256_loadu_si256((const __m256i*)(a + 2U * n + i)), bv));
		acc3 = _mm256_add_epi16(acc3, _mm256_mullo_epi16(_mm256_loadu_si256((const __m256i*)(a + 3U * n + i)), bv));
	}

	/* The three pairwise reductions gather the four sums in each 128-bit half. */
	t0 = _mm256_hadd_epi16(acc0, acc1);
	t1 = _mm256_hadd_epi16(acc2, acc3);
	t0 = _mm256_hadd_epi16(t0, t1);
	t0 = _mm256_hadd_epi16(t0, t0);

	return _mm_add_epi16(_mm256_castsi256_si128(t0), _mm256_extracti128_si256(t0, 1));
}

void qsc_frodo_avx2_matrix_rows(size_t n, uint16_t* rows, const uint8_t* seed, size_t index)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(rows != NULL);
	QSC_ASSERT(seed != NULL);
	QSC_ASSERT(index <= n - QSC_FRODO_AVX2_TILE_ROWS);
	QSC_ASSERT(index % QSC_FRODO_AVX2_TILE_ROWS == 0U);

	uint8_t input[QSC_FRODO_AVX2_TILE_ROWS][2U + FRODO_AVX2_SEEDA_SIZE];

	for (size_t i = 0U; i < QSC_FRODO_AVX2_TILE_ROWS; ++i)
	{
		qsc_intutils_le16to8(input[i], (uint16_t)(index + i));
		qsc_memutils_copy(input[i] + 2U, seed, FRODO_AVX2_SEEDA_SIZE);
	}

	qsc_shake_128x4((uint8_t*)rows, (uint8_t*)(rows + n), (uint8_t*)(rows + 2U * n), (uint8_t*)(rows + 3U * n),
		n * sizeof(uint16_t), input[0U], input[1U], input[2U], input[3U], sizeof(input[0U]));
}

void qsc_frodo_avx2_mul_as(size_t n, uint16_t* e, const uint16_t* st, const uint8_t* seed, uint16_t* rows)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(e != NULL);
	QSC_ASSERT(st != NULL);
	QSC_ASSERT(seed != NULL);
	QSC_ASSERT(rows != NULL);

	__m128i sums;
	uint16_t* dest;

	for (size_t i = 0U; i < n; i += QSC_FRODO_AVX2_TILE_ROWS)
	{
		qsc_frodo_avx2_matrix_rows(n, rows, seed, i);
		dest = e + i * FRODO_AVX2_NBAR;

		for (size_t j = 0U; j < FRODO_AVX2_NBAR; ++j)
		{
			sums = frodo_avx2_dot4(n, rows, st + j * n);
			dest[j] = (uint16_t)((uint32_t)dest[j] + (uint32_t)_mm_extract_epi16(sums, 0));
			dest[FRODO_AVX2_NBAR + j] = (uint16_t)((uint32_t)dest[FRODO_AVX2_NBAR + j] + (uint32_t)_mm_extract_epi16(sums, 1));
			dest[2U * FRODO_AVX2_NBAR + j] = (uint16_t)((uint32_t)dest[2U * FRODO_AVX2_NBAR + j] + (uint32_t)_mm_extract_epi16(sums, 2));
			dest[3U * FRODO_AVX2_NBAR + j] = (uint16_t)((uint32_t)dest[3U * FRODO_AVX2_NBAR + j] + (uint32_t)_mm_extract_epi16(sums, 3));
		}
	}
}

void qsc_frodo_avx2_mul_sa(size_t n, uint16_t* e, const uint16_t* s, const uint8_t* seed, uint16_t* rows)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(e != NULL);
	QSC_ASSERT(s != NULL);
	QSC_ASSERT(seed != NULL);
	QSC_ASSERT(rows != NULL);

	__m256i s0;
	__m256i s1;
	__m256i s2;
	__m256i s3;
	__m256i t0;
	__m256i t1;
	uint16_t* dest;

	for (size_t i = 0U; i < n; i += QSC_FRODO_AVX2_TILE_ROWS)
	{
		qsc_frodo_avx2_matrix_rows(n, rows, seed, i);

		for (size_t j = 0U; j < FRODO_AVX2_NBAR; ++j)
		{
			dest = e + j * n;
			/* Broadcast the low 16 bits without an out-of-range signed conversion. */
			s0 = _mm256_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i]));
			s1 = _mm256_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i + 1U]));
			s2 = _mm256_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i + 2U]));
			s3 = _mm256_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[j * n + i + 3U]));

			for (size_t k = 0U; k < n; k += FRODO_AVX2_LANES)
			{
				t0 = _mm256_mullo_epi16(_mm256_loadu_si256((const __m256i*)(rows + k)), s0);
				t1 = _mm256_mullo_epi16(_mm256_loadu_si256((const __m256i*)(rows + n + k)), s1);
				t0 = _mm256_add_epi16(t0, t1);
				t1 = _mm256_mullo_epi16(_mm256_loadu_si256((const __m256i*)(rows + 2U * n + k)), s2);
				t0 = _mm256_add_epi16(t0, t1);
				t1 = _mm256_mullo_epi16(_mm256_loadu_si256((const __m256i*)(rows + 3U * n + k)), s3);
				t0 = _mm256_add_epi16(t0, t1);
				t0 = _mm256_add_epi16(t0, _mm256_loadu_si256((const __m256i*)(dest + k)));
				_mm256_storeu_si256((__m256i*)(dest + k), t0);
			}
		}
	}
}

void qsc_frodo_avx2_mul_sb(size_t n, uint16_t* e, const uint16_t* s, const uint16_t* b)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(e != NULL);
	QSC_ASSERT(s != NULL);
	QSC_ASSERT(b != NULL);

	__m256i acc;
	__m256i scalars;
	__m128i lo;
	__m128i hi;
	__m128i sum;
	uint16_t* dest;

	for (size_t i = 0U; i < FRODO_AVX2_NBAR; ++i)
	{
		acc = _mm256_setzero_si256();

		for (size_t j = 0U; j < n; j += 2U)
		{
			lo = _mm_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[i * n + j]));
			hi = _mm_broadcastw_epi16(_mm_cvtsi32_si128((int32_t)s[i * n + j + 1U]));
			scalars = _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1);
			acc = _mm256_add_epi16(acc, _mm256_mullo_epi16(_mm256_loadu_si256((const __m256i*)(b + j * FRODO_AVX2_NBAR)), scalars));
		}

		dest = e + i * FRODO_AVX2_NBAR;
		sum = _mm_add_epi16(_mm256_castsi256_si128(acc), _mm256_extracti128_si256(acc, 1));
		sum = _mm_add_epi16(sum, _mm_loadu_si128((const __m128i*)dest));
		_mm_storeu_si128((__m128i*)dest, sum);
	}
}

void qsc_frodo_avx2_sub_bs(size_t n, uint16_t* c, const uint16_t* b, const uint16_t* st)
{
	QSC_ASSERT(n == 640U || n == 976U || n == 1344U);
	QSC_ASSERT(c != NULL);
	QSC_ASSERT(b != NULL);
	QSC_ASSERT(st != NULL);

	__m128i sums;
	uint16_t* dest;

	for (size_t i = 0U; i < FRODO_AVX2_NBAR; ++i)
	{
		for (size_t j = 0U; j < FRODO_AVX2_NBAR; j += QSC_FRODO_AVX2_TILE_ROWS)
		{
			dest = c + i * FRODO_AVX2_NBAR + j;
			sums = frodo_avx2_dot4(n, st + j * n, b + i * n);
			sums = _mm_sub_epi16(_mm_loadl_epi64((const __m128i*)dest), sums);
			_mm_storel_epi64((__m128i*)dest, sums);
		}
	}
}

#endif
