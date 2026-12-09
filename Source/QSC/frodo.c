#include "frodo.h"
#include "frodobase_avx2.h"
#include "frodobase_avx512.h"
#include "frodobase_neon.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"

/*! \file frodo.c
 * \brief Native QSC implementation of salted FrodoKEM-SHAKE.
 *
 * \details Implements the published FrodoKEM algorithm using QSC SHAKE,
 * row-streamed matrix multiplication and fixed-bound unsigned arithmetic.
 * AVX512BW builds select eight-row SHAKE128 matrix kernels, AVX2 builds
 * select four-row kernels, ARM64 NEON builds select four-row kernels, and
 * other builds retain portable matrix arithmetic.
 * The matrix A is never materialized in full. Each invocation owns its
 * workspace; no mutable global cryptographic state is used.
 */

/*! \def FRODO_NBAR
 * \brief Fixed small matrix dimension.
 */
#define FRODO_NBAR 8U

/*! \def FRODO_SMALL_MATRIX
 * \brief Coefficient count of an 8-by-8 matrix.
 */
#define FRODO_SMALL_MATRIX (FRODO_NBAR * FRODO_NBAR)

/*! \def FRODO_MAX_N
 * \brief Largest public matrix dimension.
 */
#define FRODO_MAX_N 1344U

/*! \def FRODO_MAX_MATRIX
 * \brief Maximum coefficient count of an n-by-8 matrix.
 */
#define FRODO_MAX_MATRIX (FRODO_MAX_N * FRODO_NBAR)

/*! \def FRODO_SEEDA_SIZE
 * \brief Public matrix seed length in bytes.
 */
#define FRODO_SEEDA_SIZE 16U

/*! \def FRODO_MAX_SECRET
 * \brief Maximum shared secret length in bytes.
 */
#define FRODO_MAX_SECRET QSC_FRODO1344_SHAREDSECRET_SIZE

/*! \def FRODO_KEYGEN_DOMAIN
 * \brief Domain separator for key generation error sampling.
 */
#define FRODO_KEYGEN_DOMAIN 0x5FU

/*! \def FRODO_ENCAP_DOMAIN
 * \brief Domain separator for encapsulation error sampling.
 */
#define FRODO_ENCAP_DOMAIN 0x96U

/*! \struct frodo_parameters
 * \brief Immutable public algorithm parameters; only the three descriptors below are used.
 */
typedef struct
{
	size_t n;                       /*!< Public matrix dimension. */
	size_t logq;                    /*!< Bits per packed coefficient. */
	size_t bits;                    /*!< Message bits per encoded coefficient. */
	size_t sslen;                   /*!< Length of a shared secret, message or public-key hash, in bytes. */
	size_t pklen;                   /*!< Public key length in bytes. */
	size_t sklen;                   /*!< Expanded private key length in bytes. */
	size_t ctlen;                   /*!< Salted ciphertext length in bytes. */
	const uint16_t* cdf;            /*!< Public distribution thresholds, excluding the terminal 32767. */
	size_t cdflen;                  /*!< Number of distribution thresholds. */
} frodo_parameters;

/*! \struct frodo_workspace
 * \brief Temporary matrices and hash input space; heap allocated and securely erased before release.
 */
typedef struct
{
	uint16_t samples[2U * FRODO_MAX_MATRIX + FRODO_SMALL_MATRIX]; /*!< S, E and optional E''; updated in place. */
	uint16_t matrix[FRODO_MAX_MATRIX]; /*!< Decoded public or ciphertext matrix. */
#if defined(QSC_FRODO_AVX512_ENABLED)
	uint16_t row[QSC_FRODO_AVX512_TILE_ROWS * FRODO_MAX_N]; /*!< Eight consecutive rows of A for the AVX512 backend. */
#elif defined(QSC_FRODO_AVX2_ENABLED)
	uint16_t row[QSC_FRODO_AVX2_TILE_ROWS * FRODO_MAX_N]; /*!< Four consecutive rows of A for the AVX2 backend. */
#elif defined(QSC_FRODO_NEON_ENABLED)
	uint16_t row[QSC_FRODO_NEON_TILE_ROWS * FRODO_MAX_N]; /*!< Four consecutive rows of A for the NEON backend. */
#else
	uint16_t row[FRODO_MAX_N];         /*!< A single row of the public matrix A. */
#endif
	uint8_t transcript[QSC_FRODO1344_CIPHERTEXT_SIZE + FRODO_MAX_SECRET]; /*!< Re-encryption and final hash buffer. */
} frodo_workspace;

/*! \brief FrodoKEM-640 discrete error distribution thresholds. */
static const uint16_t frodo640_cdf[] = { 4643U, 13363U, 20579U, 25843U, 29227U, 31145U, 32103U, 32525U, 32689U, 32745U, 32762U, 32766U };

/*! \brief FrodoKEM-976 discrete error distribution thresholds. */
static const uint16_t frodo976_cdf[] = { 5638U, 15915U, 23689U, 28571U, 31116U, 32217U, 32613U, 32731U, 32760U, 32766U };

/*! \brief FrodoKEM-1344 discrete error distribution thresholds. */
static const uint16_t frodo1344_cdf[] = { 9142U, 23462U, 30338U, 32361U, 32725U, 32765U };

/*! \brief Fixed FrodoKEM-640-SHAKE parameters. */
static const frodo_parameters frodo640_params =
{
	640U, 15U, 2U, QSC_FRODO640_SHAREDSECRET_SIZE,
	QSC_FRODO640_PUBLICKEY_SIZE, QSC_FRODO640_PRIVATEKEY_SIZE, QSC_FRODO640_CIPHERTEXT_SIZE,
	frodo640_cdf, sizeof(frodo640_cdf) / sizeof(frodo640_cdf[0U])
};

/*! \brief Fixed FrodoKEM-976-SHAKE parameters. */
static const frodo_parameters frodo976_params =
{
	976U, 16U, 3U, QSC_FRODO976_SHAREDSECRET_SIZE,
	QSC_FRODO976_PUBLICKEY_SIZE, QSC_FRODO976_PRIVATEKEY_SIZE, QSC_FRODO976_CIPHERTEXT_SIZE,
	frodo976_cdf, sizeof(frodo976_cdf) / sizeof(frodo976_cdf[0U])
};

/*! \brief Fixed FrodoKEM-1344-SHAKE parameters. */
static const frodo_parameters frodo1344_params =
{
	1344U, 16U, 4U, QSC_FRODO1344_SHAREDSECRET_SIZE,
	QSC_FRODO1344_PUBLICKEY_SIZE, QSC_FRODO1344_PRIVATEKEY_SIZE, QSC_FRODO1344_CIPHERTEXT_SIZE,
	frodo1344_cdf, sizeof(frodo1344_cdf) / sizeof(frodo1344_cdf[0U])
};

/*! \brief Apply the parameter set's KEM XOF.
 * \param p: Immutable parameter descriptor.
 * \param output: Caller-owned output of outlen bytes.
 * \param outlen: Output byte count.
 * \param input: Read-only input of inlen bytes, disjoint from output.
 * \param inlen: Input byte count.
 */
static void frodo_xof(const frodo_parameters* p, uint8_t* output, size_t outlen, const uint8_t* input, size_t inlen)
{
	if (p->sslen == QSC_FRODO640_SHAREDSECRET_SIZE)
	{
		qsc_shake128_compute(output, outlen, input, inlen);
	}
	else
	{
		qsc_shake256_compute(output, outlen, input, inlen);
	}
}

/*! \brief Interpret little-endian words in an aligned native coefficient array.
 * \param words: Array of count uint16_t coefficients containing little-endian bytes.
 * \param count: Coefficient count.
 */
static void frodo_import_words(uint16_t* words, size_t count)
{
#if defined(QSC_SYSTEM_IS_BIG_ENDIAN)
	for (size_t i = 0U; i < count; ++i)
	{
		words[i] = qsc_intutils_le8to16((const uint8_t*)&words[i]);
	}
#else
	(void)words;
	(void)count;
#endif
}

/*! \brief Pack coefficients into the standard most-significant-bit-first byte stream.
 * \param p: Immutable parameter descriptor.
 * \param output: Caller-owned output of count * logq / 8 bytes.
 * \param input: Read-only coefficient array of count words.
 * \param count: Coefficient count, a multiple of eight.
 * \note Coefficients are reduced modulo q as they are packed.
 */
static void frodo_pack(const frodo_parameters* p, uint8_t* output, const uint16_t* input, size_t count)
{
	const uint32_t mask = ((uint32_t)1U << p->logq) - 1U;
	uint32_t acc;
	size_t bits;
	size_t pos;

	acc = 0U;
	bits = 0U;
	pos = 0U;

	for (size_t i = 0U; i < count; ++i)
	{
		acc = (acc << p->logq) | ((uint32_t)input[i] & mask);
		bits += p->logq;

		while (bits >= 8U)
		{
			bits -= 8U;
			output[pos] = (uint8_t)(acc >> bits);
			++pos;
		}
	}
}

/*! \brief Decode the standard most-significant-bit-first coefficient stream.
 * \param p: Immutable parameter descriptor.
 * \param output: Caller-owned coefficient array of count words.
 * \param input: Read-only packed input of count * logq / 8 bytes.
 * \param count: Coefficient count, a multiple of eight.
 */
static void frodo_unpack(const frodo_parameters* p, uint16_t* output, const uint8_t* input, size_t count)
{
	const uint32_t mask = ((uint32_t)1U << p->logq) - 1U;
	uint32_t acc;
	size_t bits;
	size_t pos;

	acc = 0U;
	bits = 0U;
	pos = 0U;

	for (size_t i = 0U; i < count; ++i)
	{
		while (bits < p->logq)
		{
			acc = (acc << 8U) | input[pos];
			++pos;
			bits += 8U;
		}

		bits -= p->logq;
		output[i] = (uint16_t)((acc >> bits) & mask);
	}
}

/*! \brief Generate and sample a fixed number of coefficients from the secret XOF.
 * \param p: Immutable parameter descriptor.
 * \param output: Aligned coefficient array of count words.
 * \param count: Coefficient count, bounded by the workspace.
 * \param seed: Read-only 2 * sslen byte noise seed.
 * \param domain: Public key generation or encapsulation domain separator.
 * \note Every coefficient scans all nonterminal thresholds; there are no secret-indexed tables.
 */
static void frodo_sample(const frodo_parameters* p, uint16_t* output, size_t count, const uint8_t* seed, uint8_t domain)
{
	uint8_t input[1U + 2U * FRODO_MAX_SECRET];
	uint32_t magnitude;
	uint32_t random;
	uint32_t sign;

	input[0U] = domain;
	qsc_memutils_copy(input + 1U, seed, 2U * p->sslen);
	frodo_xof(p, (uint8_t*)output, count * sizeof(uint16_t), input, 1U + 2U * p->sslen);
	qsc_memutils_secure_erase(input, sizeof(input));
	frodo_import_words(output, count);

	for (size_t i = 0U; i < count; ++i)
	{
		random = (uint32_t)output[i] >> 1U;
		sign = 0U - ((uint32_t)output[i] & 1U);
		magnitude = 0U;

		for (size_t j = 0U; j < p->cdflen; ++j)
		{
			magnitude += ((uint32_t)p->cdf[j] - random) >> 31U;
		}

		output[i] = (uint16_t)((magnitude ^ sign) - sign);
	}
}

#if !defined(QSC_FRODO_AVX512_ENABLED) && !defined(QSC_FRODO_AVX2_ENABLED) && !defined(QSC_FRODO_NEON_ENABLED)
/*! \brief Generate one row of the public matrix from SHAKE128.
 * \param p: Immutable parameter descriptor.
 * \param output: Array of n native uint16_t coefficients.
 * \param seed: Read-only 16-byte public seed.
 * \param index: Public row index less than n.
 * \note Reduction modulo 2^15 can be deferred to packing or decoding because q divides 2^16.
 */
static void frodo_matrix_row(const frodo_parameters* p, uint16_t* output, const uint8_t* seed, size_t index)
{
	uint8_t input[2U + FRODO_SEEDA_SIZE];

	qsc_intutils_le16to8(input, (uint16_t)index);
	qsc_memutils_copy(input + 2U, seed, FRODO_SEEDA_SIZE);
	qsc_shake128_compute((uint8_t*)output, p->n * sizeof(uint16_t), input, sizeof(input));
	frodo_import_words(output, p->n);
}

/*! \brief Compute a dot product modulo 2^16.
 * \param a: Read-only array of count coefficients.
 * \param b: Read-only array of count coefficients.
 * \param count: Public coefficient count.
 * \return Low sixteen bits of the dot product.
 * \note Unsigned 32-bit wraparound preserves the required low bits.
 */
static uint16_t frodo_dot(const uint16_t* a, const uint16_t* b, size_t count)
{
	uint32_t sum;

	sum = 0U;

	for (size_t i = 0U; i < count; ++i)
	{
		sum += (uint32_t)a[i] * (uint32_t)b[i];
	}

	return (uint16_t)sum;
}

#endif

/*! \brief Accumulate A*S into the row-major error matrix E.
 * \param p: Immutable parameter descriptor.
 * \param e: In/out n-by-8 row-major matrix.
 * \param st: Read-only 8-by-n transposed secret matrix.
 * \param seed: Read-only 16-byte public A seed.
 * \param row: Caller-owned scratch of n coefficients (portable), 4 * n (AVX2 or NEON) or 8 * n (AVX512).
 */
static void frodo_mul_as(const frodo_parameters* p, uint16_t* e, const uint16_t* st, const uint8_t* seed, uint16_t* row)
{
#if defined(QSC_FRODO_AVX512_ENABLED)
	qsc_frodo_avx512_mul_as(p->n, e, st, seed, row);
#elif defined(QSC_FRODO_AVX2_ENABLED)
	qsc_frodo_avx2_mul_as(p->n, e, st, seed, row);
#elif defined(QSC_FRODO_NEON_ENABLED)
	qsc_frodo_neon_mul_as(p->n, e, st, seed, row);
#else
	for (size_t i = 0U; i < p->n; ++i)
	{
		frodo_matrix_row(p, row, seed, i);

		for (size_t j = 0U; j < FRODO_NBAR; ++j)
		{
			e[i * FRODO_NBAR + j] = (uint16_t)((uint32_t)e[i * FRODO_NBAR + j] + frodo_dot(row, st + j * p->n, p->n));
		}
	}
#endif
}

/*! \brief Accumulate S'*A in the row-major error matrix E'.
 * \param p: Immutable parameter descriptor.
 * \param e: In/out 8-by-n row-major matrix.
 * \param s: Read-only 8-by-n secret matrix.
 * \param seed: Read-only 16-byte public A seed.
 * \param row: Caller-owned scratch of n coefficients (portable), 4 * n (AVX2 or NEON) or 8 * n (AVX512).
 * \note The inner loop streams contiguous coefficients without secret-dependent addressing.
 */
static void frodo_mul_sa(const frodo_parameters* p, uint16_t* e, const uint16_t* s, const uint8_t* seed, uint16_t* row)
{
#if defined(QSC_FRODO_AVX512_ENABLED)
	qsc_frodo_avx512_mul_sa(p->n, e, s, seed, row);
#elif defined(QSC_FRODO_AVX2_ENABLED)
	qsc_frodo_avx2_mul_sa(p->n, e, s, seed, row);
#elif defined(QSC_FRODO_NEON_ENABLED)
	qsc_frodo_neon_mul_sa(p->n, e, s, seed, row);
#else
	uint16_t* dest;
	uint32_t scalar;

	for (size_t i = 0U; i < p->n; ++i)
	{
		frodo_matrix_row(p, row, seed, i);

		for (size_t j = 0U; j < FRODO_NBAR; ++j)
		{
			dest = e + j * p->n;
			scalar = s[j * p->n + i];

			for (size_t k = 0U; k < p->n; ++k)
			{
				dest[k] = (uint16_t)((uint32_t)dest[k] + scalar * (uint32_t)row[k]);
			}
		}
	}
#endif
}

/*! \brief Accumulate S'*B in the 8-by-8 error matrix E''.
 * \param p: Immutable parameter descriptor.
 * \param e: In/out 64 row-major coefficients.
 * \param s: Read-only 8-by-n row-major secret matrix.
 * \param b: Read-only n-by-8 row-major public-key matrix.
 */
static void frodo_mul_sb(const frodo_parameters* p, uint16_t* e, const uint16_t* s, const uint16_t* b)
{
#if defined(QSC_FRODO_AVX512_ENABLED)
	qsc_frodo_avx512_mul_sb(p->n, e, s, b);
#elif defined(QSC_FRODO_AVX2_ENABLED)
	qsc_frodo_avx2_mul_sb(p->n, e, s, b);
#elif defined(QSC_FRODO_NEON_ENABLED)
	qsc_frodo_neon_mul_sb(p->n, e, s, b);
#else
	uint32_t scalar;

	for (size_t i = 0U; i < FRODO_NBAR; ++i)
	{
		for (size_t j = 0U; j < p->n; ++j)
		{
			scalar = s[i * p->n + j];

			for (size_t k = 0U; k < FRODO_NBAR; ++k)
			{
				e[i * FRODO_NBAR + k] = (uint16_t)((uint32_t)e[i * FRODO_NBAR + k] + scalar * (uint32_t)b[j * FRODO_NBAR + k]);
			}
		}
	}
#endif
}

/*! \brief Subtract B'*S from the decoded ciphertext matrix C.
 * \param p: Immutable parameter descriptor.
 * \param c: In/out 64 row-major coefficients.
 * \param b: Read-only 8-by-n ciphertext matrix.
 * \param st: Read-only 8-by-n transposed secret matrix.
 */
static void frodo_sub_bs(const frodo_parameters* p, uint16_t* c, const uint16_t* b, const uint16_t* st)
{
#if defined(QSC_FRODO_AVX512_ENABLED)
	qsc_frodo_avx512_sub_bs(p->n, c, b, st);
#elif defined(QSC_FRODO_AVX2_ENABLED)
	qsc_frodo_avx2_sub_bs(p->n, c, b, st);
#elif defined(QSC_FRODO_NEON_ENABLED)
	qsc_frodo_neon_sub_bs(p->n, c, b, st);
#else
	for (size_t i = 0U; i < FRODO_NBAR; ++i)
	{
		for (size_t j = 0U; j < FRODO_NBAR; ++j)
		{
			c[i * FRODO_NBAR + j] = (uint16_t)((uint32_t)c[i * FRODO_NBAR + j] - frodo_dot(b + i * p->n, st + j * p->n, p->n));
		}
	}
#endif
}

/*! \brief Add the encoded message to an 8-by-8 ciphertext matrix.
 * \param p: Immutable parameter descriptor.
 * \param c: In/out 64 row-major coefficients.
 * \param mu: Read-only sslen-byte message.
 */
static void frodo_encode(const frodo_parameters* p, uint16_t* c, const uint8_t* mu)
{
	const uint32_t mask = ((uint32_t)1U << p->bits) - 1U;
	const size_t shift = p->logq - p->bits;
	uint32_t word;

	for (size_t i = 0U; i < FRODO_NBAR; ++i)
	{
		word = 0U;

		for (size_t j = 0U; j < p->bits; ++j)
		{
			word |= (uint32_t)mu[i * p->bits + j] << (8U * j);
		}

		for (size_t j = 0U; j < FRODO_NBAR; ++j)
		{
			c[i * FRODO_NBAR + j] = (uint16_t)((uint32_t)c[i * FRODO_NBAR + j] + ((word & mask) << shift));
			word >>= p->bits;
		}
	}
}

/*! \brief Decode a noisy 8-by-8 matrix to a message by rounding modulo q.
 * \param p: Immutable parameter descriptor.
 * \param mu: Caller-owned sslen-byte message output.
 * \param c: Read-only 64 row-major coefficients.
 */
static void frodo_decode(const frodo_parameters* p, uint8_t* mu, const uint16_t* c)
{
	const uint32_t mask = ((uint32_t)1U << p->bits) - 1U;
	const size_t shift = p->logq - p->bits;
	const uint32_t half = (uint32_t)1U << (shift - 1U);
	uint32_t word;
	uint32_t symbol;

	for (size_t i = 0U; i < FRODO_NBAR; ++i)
	{
		word = 0U;

		for (size_t j = 0U; j < FRODO_NBAR; ++j)
		{
			symbol = (((uint32_t)c[i * FRODO_NBAR + j] + half) >> shift) & mask;
			word |= symbol << (p->bits * j);
		}

		for (size_t j = 0U; j < p->bits; ++j)
		{
			mu[i * p->bits + j] = (uint8_t)(word >> (8U * j));
		}
	}
}

/*! \brief Derive the re-encryption noise seed and candidate shared key.
 * \param p: Immutable parameter descriptor.
 * \param seedkey: Output of 3 * sslen bytes (seedSE || k).
 * \param pkh: Read-only sslen-byte public-key hash.
 * \param mu: Read-only sslen-byte message.
 * \param salt: Read-only 2 * sslen-byte salt.
 */
static void frodo_derive(const frodo_parameters* p, uint8_t* seedkey, const uint8_t* pkh, const uint8_t* mu, const uint8_t* salt)
{
	uint8_t input[4U * FRODO_MAX_SECRET];

	qsc_memutils_copy(input, pkh, p->sslen);
	qsc_memutils_copy(input + p->sslen, mu, p->sslen);
	qsc_memutils_copy(input + 2U * p->sslen, salt, 2U * p->sslen);
	frodo_xof(p, seedkey, 3U * p->sslen, input, 4U * p->sslen);
	qsc_memutils_secure_erase(input, sizeof(input));
}

/*! \brief Re-encrypt a message using the supplied noise seed.
 * \param p: Immutable parameter descriptor.
 * \param output: Ciphertext matrix output of ctlen - 2 * sslen bytes (excludes salt).
 * \param pk: Read-only public key of pklen bytes.
 * \param mu: Read-only sslen-byte message.
 * \param seed: Read-only 2 * sslen-byte noise seed.
 * \param w: Exclusive caller-owned workspace, disjoint from pk, mu and seed; output may be w->transcript.
 */
static void frodo_encrypt(const frodo_parameters* p, uint8_t* output, const uint8_t* pk, const uint8_t* mu, const uint8_t* seed, frodo_workspace* w)
{
	const size_t count = p->n * FRODO_NBAR;
	const size_t packed = count * p->logq / 8U;
	uint16_t* e;
	uint16_t* v;

	e = w->samples + count;
	v = e + count;
	frodo_sample(p, w->samples, 2U * count + FRODO_SMALL_MATRIX, seed, FRODO_ENCAP_DOMAIN);
	frodo_mul_sa(p, e, w->samples, pk, w->row);
	frodo_pack(p, output, e, count);
	frodo_unpack(p, w->matrix, pk + FRODO_SEEDA_SIZE, count);
	frodo_mul_sb(p, v, w->samples, w->matrix);
	frodo_encode(p, v, mu);
	frodo_pack(p, output + packed, v, FRODO_SMALL_MATRIX);
}

/*! \brief Erase and release a workspace allocated with qsc_memutils_malloc.
 * \param w: Exclusive owned allocation, or null.
 * \note This deliberately pairs the ordinary allocator with ordinary free.
 */
static void frodo_workspace_free(frodo_workspace* w)
{
	if (w != NULL)
	{
		qsc_memutils_secure_erase(w, sizeof(*w));
		qsc_memutils_alloc_free(w);
	}
}

/*! \brief Clear two caller-owned output buffers on a public operational failure.
 * \param first: Output buffer of firstlen bytes, or null.
 * \param firstlen: First buffer byte count.
 * \param second: Output buffer of secondlen bytes, or null.
 * \param secondlen: Second buffer byte count.
 */
static void frodo_clear_outputs(uint8_t* first, size_t firstlen, uint8_t* second, size_t secondlen)
{
	if (first != NULL)
	{
		qsc_memutils_secure_erase(first, firstlen);
	}

	if (second != NULL)
	{
		qsc_memutils_secure_erase(second, secondlen);
	}
}

/*! \brief Generate the public key and standard expanded private key from raw entropy.
 * \param p: Immutable parameter descriptor.
 * \param publickey: Output of pklen bytes.
 * \param privatekey: Output of sklen bytes.
 * \param seed: Read-only 3 * sslen + 16 bytes of raw entropy.
 * \return True on success, false on invalid pointers or allocation failure; outputs cleared on failure.
 */
static bool frodo_generate_seeded_keypair(const frodo_parameters* p, uint8_t* publickey, uint8_t* privatekey, const uint8_t* seed)
{
	const size_t count = p->n * FRODO_NBAR;
	frodo_workspace* w;
	uint8_t* serialized;
	bool res;

	res = false;

	if (publickey != NULL && privatekey != NULL && seed != NULL)
	{
		w = (frodo_workspace*)qsc_memutils_malloc(sizeof(frodo_workspace));

		if (w != NULL)
		{
			frodo_xof(p, publickey, FRODO_SEEDA_SIZE, seed + 3U * p->sslen, FRODO_SEEDA_SIZE);
			frodo_sample(p, w->samples, 2U * count, seed + p->sslen, FRODO_KEYGEN_DOMAIN);
			frodo_mul_as(p, w->samples + count, w->samples, publickey, w->row);
			frodo_pack(p, publickey + FRODO_SEEDA_SIZE, w->samples + count, count);
			qsc_memutils_copy(privatekey, seed, p->sslen);
			qsc_memutils_copy(privatekey + p->sslen, publickey, p->pklen);
			serialized = privatekey + p->sslen + p->pklen;

			for (size_t i = 0U; i < count; ++i)
			{
				qsc_intutils_le16to8(serialized + 2U * i, w->samples[i]);
			}

			frodo_xof(p, serialized + 2U * count, p->sslen, publickey, p->pklen);
			frodo_workspace_free(w);
			res = true;
		}
	}

	if (res == false)
	{
		frodo_clear_outputs(publickey, p->pklen, privatekey, p->sklen);
	}

	return res;
}

/*! \brief Generate a key pair with a single RNG call.
 * \param p: Immutable parameter descriptor.
 * \param publickey: Output of pklen bytes.
 * \param privatekey: Output of sklen bytes.
 * \param rng_generate: Secure random provider, fills 3 * sslen + 16 bytes or returns false.
 * \return True on success, false on invalid pointers, RNG failure or allocation failure; outputs cleared on failure.
 */
static bool frodo_generate_keypair(const frodo_parameters* p, uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	uint8_t seed[QSC_FRODO1344_KEYGEN_SEED_SIZE];
	bool res;

	res = false;

	if (publickey != NULL && privatekey != NULL && rng_generate != NULL)
	{
		if (rng_generate(seed, 3U * p->sslen + FRODO_SEEDA_SIZE) == true)
		{
			res = frodo_generate_seeded_keypair(p, publickey, privatekey, seed);
		}
	}

	qsc_memutils_secure_erase(seed, sizeof(seed));

	if (res == false)
	{
		frodo_clear_outputs(publickey, p->pklen, privatekey, p->sklen);
	}

	return res;
}

/*! \brief Encapsulate using standard raw message and salt randomness.
 * \param p: Immutable parameter descriptor.
 * \param secret: Output of sslen bytes.
 * \param ciphertext: Output of ctlen bytes.
 * \param publickey: Read-only pklen-byte public key.
 * \param seed: Read-only 3 * sslen bytes of raw entropy.
 * \return True on success, false on invalid pointers or allocation failure; outputs cleared on failure.
 */
static bool frodo_seeded_encapsulate(const frodo_parameters* p, uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, const uint8_t* seed)
{
	uint8_t pkh[FRODO_MAX_SECRET];
	uint8_t seedkey[3U * FRODO_MAX_SECRET];
	frodo_workspace* w;
	bool res;

	res = false;

	if (secret != NULL && ciphertext != NULL && publickey != NULL && seed != NULL)
	{
		w = (frodo_workspace*)qsc_memutils_malloc(sizeof(frodo_workspace));

		if (w != NULL)
		{
			frodo_xof(p, pkh, p->sslen, publickey, p->pklen);
			frodo_derive(p, seedkey, pkh, seed, seed + p->sslen);
			frodo_encrypt(p, ciphertext, publickey, seed, seedkey, w);
			qsc_memutils_copy(ciphertext + p->ctlen - 2U * p->sslen, seed + p->sslen, 2U * p->sslen);
			qsc_memutils_copy(w->transcript, ciphertext, p->ctlen);
			qsc_memutils_copy(w->transcript + p->ctlen, seedkey + 2U * p->sslen, p->sslen);
			frodo_xof(p, secret, p->sslen, w->transcript, p->ctlen + p->sslen);
			frodo_workspace_free(w);
			res = true;
		}
	}

	qsc_memutils_secure_erase(pkh, sizeof(pkh));
	qsc_memutils_secure_erase(seedkey, sizeof(seedkey));

	if (res == false)
	{
		frodo_clear_outputs(secret, p->sslen, ciphertext, p->ctlen);
	}

	return res;
}

/*! \brief Encapsulate with a single RNG call.
 * \param p: Immutable parameter descriptor.
 * \param secret: Output of sslen bytes.
 * \param ciphertext: Output of ctlen bytes.
 * \param publickey: Read-only pklen-byte public key.
 * \param rng_generate: Secure random provider, fills 3 * sslen bytes or returns false.
 * \return True on success, false on invalid pointers, RNG failure or allocation failure; outputs cleared on failure.
 */
static bool frodo_encapsulate(const frodo_parameters* p, uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, bool (*rng_generate)(uint8_t*, size_t))
{
	uint8_t seed[QSC_FRODO1344_ENCAP_SEED_SIZE];
	bool res;

	res = false;

	if (secret != NULL && ciphertext != NULL && publickey != NULL && rng_generate != NULL)
	{
		if (rng_generate(seed, 3U * p->sslen) == true)
		{
			res = frodo_seeded_encapsulate(p, secret, ciphertext, publickey, seed);
		}
	}

	qsc_memutils_secure_erase(seed, sizeof(seed));

	if (res == false)
	{
		frodo_clear_outputs(secret, p->sslen, ciphertext, p->ctlen);
	}

	return res;
}

/*! \brief Replace the candidate key with the fallback on any re-encryption mismatch.
 * \param dest: In/out candidate key of length bytes.
 * \param fallback: Read-only fallback key of length bytes.
 * \param length: Public key length in bytes (16, 24 or 32).
 * \param difference: Bitwise mismatch accumulator from qsc_intutils_verify (zero or nonzero).
 * \note Uses the QSC conditional move with its GCC/Clang value barrier.
 * On other compilers the volatile arithmetic mask avoids exposing a Boolean selection;
 * generated machine code still requires platform-specific side-channel review.
 */
static void frodo_select_key(uint8_t* dest, const uint8_t* fallback, size_t length, uint32_t difference)
{
	const uint32_t mismatch = (difference | (0U - difference)) >> 31U;

#if defined(__GNUC__) || defined(__clang__)
	qsc_intutils_cmov(dest, fallback, length, (uint8_t)mismatch);
#else
	volatile uint8_t mask;

	mask = (uint8_t)(0U - mismatch);

	for (size_t i = 0U; i < length; ++i)
	{
		dest[i] ^= (uint8_t)(mask & (uint8_t)(dest[i] ^ fallback[i]));
	}
#endif
}

/*! \brief Recover the shared key or the standard implicit-rejection key.
 * \param p: Immutable parameter descriptor.
 * \param secret: Caller-owned output of sslen bytes.
 * \param ciphertext: Read-only ciphertext of ctlen bytes.
 * \param privatekey: Read-only expanded private key of sklen bytes.
 * \return True if completed, regardless of ciphertext validity; false on null arguments or allocation failure.
 * \note On operational failure, non-null secret is securely cleared.
 */
static bool frodo_decapsulate(const frodo_parameters* p, uint8_t* secret, const uint8_t* ciphertext, const uint8_t* privatekey)
{
	const size_t count = p->n * FRODO_NBAR;
	const size_t packed = count * p->logq / 8U;
	const size_t matrixlen = p->ctlen - 2U * p->sslen;
	uint16_t c[FRODO_SMALL_MATRIX];
	uint8_t mu[FRODO_MAX_SECRET];
	uint8_t seedkey[3U * FRODO_MAX_SECRET];
	const uint8_t* pk;
	const uint8_t* serialized;
	frodo_workspace* w;
	uint32_t difference;
	bool res;

	res = false;

	if (secret != NULL && ciphertext != NULL && privatekey != NULL)
	{
		w = (frodo_workspace*)qsc_memutils_malloc(sizeof(frodo_workspace));

		if (w != NULL)
		{
			pk = privatekey + p->sslen;
			serialized = pk + p->pklen;
			frodo_unpack(p, w->matrix, ciphertext, count);
			frodo_unpack(p, c, ciphertext + packed, FRODO_SMALL_MATRIX);

			for (size_t i = 0U; i < count; ++i)
			{
				w->samples[i] = qsc_intutils_le8to16(serialized + 2U * i);
			}

			frodo_sub_bs(p, c, w->matrix, w->samples);
			frodo_decode(p, mu, c);
			frodo_derive(p, seedkey, serialized + 2U * count, mu, ciphertext + matrixlen);
			frodo_encrypt(p, w->transcript, pk, mu, seedkey, w);
			/* Compare both regenerated packed matrices, then use the original ciphertext in the final XOF. */
			difference = (uint32_t)qsc_intutils_verify(w->transcript, ciphertext, matrixlen);
			frodo_select_key(seedkey + 2U * p->sslen, privatekey, p->sslen, difference);
			qsc_memutils_copy(w->transcript, ciphertext, p->ctlen);
			qsc_memutils_copy(w->transcript + p->ctlen, seedkey + 2U * p->sslen, p->sslen);
			frodo_xof(p, secret, p->sslen, w->transcript, p->ctlen + p->sslen);
			frodo_workspace_free(w);
			res = true;
		}
	}

	qsc_memutils_secure_erase(c, sizeof(c));
	qsc_memutils_secure_erase(mu, sizeof(mu));
	qsc_memutils_secure_erase(seedkey, sizeof(seedkey));

	if (res == false && secret != NULL)
	{
		qsc_memutils_secure_erase(secret, p->sslen);
	}

	return res;
}

bool qsc_frodo640_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return frodo_generate_keypair(&frodo640_params, publickey, privatekey, rng_generate);
}

bool qsc_frodo640_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t* seed)
{
	return frodo_generate_seeded_keypair(&frodo640_params, publickey, privatekey, seed);
}

bool qsc_frodo640_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, bool (*rng_generate)(uint8_t*, size_t))
{
	return frodo_encapsulate(&frodo640_params, secret, ciphertext, publickey, rng_generate);
}

bool qsc_frodo640_seeded_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, const uint8_t* seed)
{
	return frodo_seeded_encapsulate(&frodo640_params, secret, ciphertext, publickey, seed);
}

bool qsc_frodo640_decapsulate(uint8_t* secret, const uint8_t* ciphertext, const uint8_t* privatekey)
{
	return frodo_decapsulate(&frodo640_params, secret, ciphertext, privatekey);
}

bool qsc_frodo976_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return frodo_generate_keypair(&frodo976_params, publickey, privatekey, rng_generate);
}

bool qsc_frodo976_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t* seed)
{
	return frodo_generate_seeded_keypair(&frodo976_params, publickey, privatekey, seed);
}

bool qsc_frodo976_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, bool (*rng_generate)(uint8_t*, size_t))
{
	return frodo_encapsulate(&frodo976_params, secret, ciphertext, publickey, rng_generate);
}

bool qsc_frodo976_seeded_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, const uint8_t* seed)
{
	return frodo_seeded_encapsulate(&frodo976_params, secret, ciphertext, publickey, seed);
}

bool qsc_frodo976_decapsulate(uint8_t* secret, const uint8_t* ciphertext, const uint8_t* privatekey)
{
	return frodo_decapsulate(&frodo976_params, secret, ciphertext, privatekey);
}

bool qsc_frodo1344_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
	return frodo_generate_keypair(&frodo1344_params, publickey, privatekey, rng_generate);
}

bool qsc_frodo1344_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t* seed)
{
	return frodo_generate_seeded_keypair(&frodo1344_params, publickey, privatekey, seed);
}

bool qsc_frodo1344_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, bool (*rng_generate)(uint8_t*, size_t))
{
	return frodo_encapsulate(&frodo1344_params, secret, ciphertext, publickey, rng_generate);
}

bool qsc_frodo1344_seeded_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, const uint8_t* seed)
{
	return frodo_seeded_encapsulate(&frodo1344_params, secret, ciphertext, publickey, seed);
}

bool qsc_frodo1344_decapsulate(uint8_t* secret, const uint8_t* ciphertext, const uint8_t* privatekey)
{
	return frodo_decapsulate(&frodo1344_params, secret, ciphertext, privatekey);
}

bool qsc_frodo_generate_keypair(uint8_t* publickey, uint8_t* privatekey, bool (*rng_generate)(uint8_t*, size_t))
{
#if defined(QSC_FRODO_S1N640)
	return qsc_frodo640_generate_keypair(publickey, privatekey, rng_generate);
#elif defined(QSC_FRODO_S3N976)
	return qsc_frodo976_generate_keypair(publickey, privatekey, rng_generate);
#elif defined(QSC_FRODO_S5N1344)
	return qsc_frodo1344_generate_keypair(publickey, privatekey, rng_generate);
#endif
}

bool qsc_frodo_generate_seeded_keypair(uint8_t* publickey, uint8_t* privatekey, const uint8_t* seed)
{
#if defined(QSC_FRODO_S1N640)
	return qsc_frodo640_generate_seeded_keypair(publickey, privatekey, seed);
#elif defined(QSC_FRODO_S3N976)
	return qsc_frodo976_generate_seeded_keypair(publickey, privatekey, seed);
#elif defined(QSC_FRODO_S5N1344)
	return qsc_frodo1344_generate_seeded_keypair(publickey, privatekey, seed);
#endif
}

bool qsc_frodo_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, bool (*rng_generate)(uint8_t*, size_t))
{
#if defined(QSC_FRODO_S1N640)
	return qsc_frodo640_encapsulate(secret, ciphertext, publickey, rng_generate);
#elif defined(QSC_FRODO_S3N976)
	return qsc_frodo976_encapsulate(secret, ciphertext, publickey, rng_generate);
#elif defined(QSC_FRODO_S5N1344)
	return qsc_frodo1344_encapsulate(secret, ciphertext, publickey, rng_generate);
#endif
}

bool qsc_frodo_seeded_encapsulate(uint8_t* secret, uint8_t* ciphertext, const uint8_t* publickey, const uint8_t* seed)
{
#if defined(QSC_FRODO_S1N640)
	return qsc_frodo640_seeded_encapsulate(secret, ciphertext, publickey, seed);
#elif defined(QSC_FRODO_S3N976)
	return qsc_frodo976_seeded_encapsulate(secret, ciphertext, publickey, seed);
#elif defined(QSC_FRODO_S5N1344)
	return qsc_frodo1344_seeded_encapsulate(secret, ciphertext, publickey, seed);
#endif
}

bool qsc_frodo_decapsulate(uint8_t* secret, const uint8_t* ciphertext, const uint8_t* privatekey)
{
#if defined(QSC_FRODO_S1N640)
	return qsc_frodo640_decapsulate(secret, ciphertext, privatekey);
#elif defined(QSC_FRODO_S3N976)
	return qsc_frodo976_decapsulate(secret, ciphertext, privatekey);
#elif defined(QSC_FRODO_S5N1344)
	return qsc_frodo1344_decapsulate(secret, ciphertext, privatekey);
#endif
}

