# QSC FrodoKEM-SHAKE

FrodoKEM is an unstructured learning-with-errors key encapsulation mechanism. QSC includes a native, independently authored implementation of the **salted SHAKE** FrodoKEM profiles. The implementation uses QSC SHAKE, memory and integer utilities and streams the public matrix rather than constructing the entire matrix in memory.

The 976 and 1344 profiles correspond to the FrodoKEM profiles of [ISO/IEC 18033-2:2006/Amd 2:2026](https://www.iso.org/standard/86890.html) (published June 2026). The 640 profile is included for compatibility and is not part of that amendment. The reference for the implemented algorithm and encodings is the pinned public [draft-longa-cfrg-frodokem-03](https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/03/) (work in progress), the official source revision and its known-answer vectors. Full final ISO document comparison remains pending; the qualification is not ISO certification or NIST ACVP validation.

Only the salted SHAKE matrix-generation variant is provided. AES matrix generation and ephemeral FrodoKEM are intentionally excluded. The AES-based deterministic RNG in the test harness is used exclusively to reproduce the official known-answer vectors. FrodoKEM is a standalone KEM, not an automatically registered TLS 1.3 named group or X.509 algorithm.

## API selection and buffer sizes

All sizes are exact byte counts. The fixed parameter-qualified APIs are available simultaneously in every library build that includes FrodoKEM.

| Parameter set | Public key | Expanded private key | Salted ciphertext | Shared secret | Keygen raw randomness | Encapsulation raw randomness |
|---|---:|---:|---:|---:|---:|---:|
| FrodoKEM-640-SHAKE | 9,616 | 19,888 | 9,752 | 16 | 64 | 48 |
| FrodoKEM-976-SHAKE | 15,632 | 31,296 | 15,792 | 24 | 88 | 72 |
| FrodoKEM-1344-SHAKE | 21,520 | 43,088 | 21,696 | 32 | 112 | 96 |

Include [frodo_multi.h](frodo_multi.h) for the preferred explicit APIs:

* `qsc_frodo640_generate_keypair`, `qsc_frodo976_generate_keypair`, `qsc_frodo1344_generate_keypair`.
* `qsc_frodo640_encapsulate`, `qsc_frodo976_encapsulate`, `qsc_frodo1344_encapsulate`.
* `qsc_frodo640_decapsulate`, `qsc_frodo976_decapsulate`, `qsc_frodo1344_decapsulate`.
* Each also has a `generate_seeded_keypair` and `seeded_encapsulate` entry point, with the corresponding profile prefix.

The fixed `QSC_FRODO640_*`, `QSC_FRODO976_*` and `QSC_FRODO1344_*` size constants in that header are authoritative.

For use with the traditional compile-selected QSC API, include [frodo.h](frodo.h). It provides the same five operations as `qsc_frodo_*` and `QSC_FRODO_*` size constants:

| Definition (select at most one) | Generic API |
|---|---|
| `QSC_FRODO_S1N640` | 640-SHAKE |
| `QSC_FRODO_S3N976` | 976-SHAKE |
| `QSC_FRODO_S5N1344` | 1344-SHAKE |
| None | 1344-SHAKE (default) |

**Important:** A non-default generic selector must be defined consistently when compiling the library and every generic caller. The generic functions have identical symbol names across selections and do not carry a buffer-length argument. Mixing selectors may cause a buffer overrun. Prefer fixed parameter-qualified APIs, especially across installed library, DLL or language boundaries. The explicit APIs and their buffer sizes are unaffected by the generic selector.

## Calling contract and key lifecycle

1. Allocate non-overlapping caller-owned buffers with the exact capacities in the header. Use heap allocation for large key/ciphertext workspaces on stack-constrained platforms.
2. Generate a keypair with a cryptographically secure RNG callback such as `qsc_csp_generate`. Share only the public key.
3. Encapsulate using the recipient's authenticated public key and fresh randomness. Send the ciphertext, not the shared secret.
4. Decapsulate using the matching expanded private key and exactly sized ciphertext. Incorporate the shared secret into an appropriately designed authenticated protocol/key schedule.
5. Erase private keys, raw randomness and shared secrets with `qsc_memutils_secure_erase` when no longer required. Match QSC allocation and release functions.

All calls return `bool`. False indicates an operational failure, such as invalid pointer arguments, entropy failure where applicable, or unavailable workspace. Non-null output buffers are cleared on reported failure; callers must still provide their documented capacities and avoid overlap. The functions do not have a length argument and cannot validate the allocation behind a pointer; validate untrusted lengths at the calling boundary before invoking them.

Decapsulation uses **implicit rejection**: a correctly sized invalid ciphertext yields a pseudorandom fallback secret and still returns true when computation completes. True is not a validity or authentication indicator. Applications must not expose ciphertext validity through additional error responses, secret comparisons or protocol-dependent timing. In the following local test example, comparing the secrets is a test assertion, not a protocol authentication mechanism.

Seeded operations implement the raw standard randomness interfaces, not a password-derived key or seed expansion scheme. Use fresh uniform random bytes outside reproducible tests. Never reuse deterministic test seeds in deployment. Calls own their internal workspaces and are reentrant with disjoint buffers and a thread-safe RNG callback; callers own all input/output buffers.

### Native C integration example (local round trip)

The following example shows a one-process round-trip test using the fixed 976 profile and the operating-system RNG. The declarations and functions use the QRCS coding convention; standalone source files must include the applicable repository license notice.

```c
#include "frodo_multi.h"
#include "csp.h"
#include "intutils.h"
#include "memutils.h"

/*! \struct frodo_example_context
 * \brief Caller-owned buffers for a local FrodoKEM-976-SHAKE test.
 */
typedef struct
{
	uint8_t publickey[QSC_FRODO976_PUBLICKEY_SIZE]; /*!< Recipient public key. */
	uint8_t privatekey[QSC_FRODO976_PRIVATEKEY_SIZE]; /*!< Recipient expanded private key. */
	uint8_t ciphertext[QSC_FRODO976_CIPHERTEXT_SIZE]; /*!< Encapsulation ciphertext. */
	uint8_t sender[QSC_FRODO976_SHAREDSECRET_SIZE]; /*!< Sender's secret. */
	uint8_t recipient[QSC_FRODO976_SHAREDSECRET_SIZE]; /*!< Recipient's secret. */
} frodo_example_context;

/*! \brief Verify a local randomized exchange with a securely erased workspace.
 * \return Zero for success, one for allocation, RNG, operation or equality failure.
 */
int main(void)
{
	frodo_example_context* ctx;
	bool passed;

	passed = false;
	ctx = (frodo_example_context*)qsc_memutils_malloc(sizeof(*ctx));

	if (ctx != NULL)
	{
		passed = qsc_frodo976_generate_keypair(ctx->publickey, ctx->privatekey, qsc_csp_generate);

		if (passed == true)
		{
			passed = qsc_frodo976_encapsulate(ctx->sender, ctx->ciphertext, ctx->publickey, qsc_csp_generate);
		}

		if (passed == true)
		{
			passed = qsc_frodo976_decapsulate(ctx->recipient, ctx->ciphertext, ctx->privatekey);
		}

		if (passed == true)
		{
			passed = qsc_intutils_verify(ctx->sender, ctx->recipient, sizeof(ctx->sender)) == 0;
		}

		qsc_memutils_secure_erase(ctx, sizeof(*ctx));
		qsc_memutils_alloc_free(ctx);
	}

	return passed == true ? 0 : 1;
}
```

## Build integration

The QSC library includes `frodo.c`, `frodobase_avx2.c`, `frodobase_avx512.c`, and `frodobase_neon.c` and their headers. Availability is selected by QSC's compile-time architecture macros and guarded intrinsics. The scalar path remains available where no eligible vector backend is selected; accelerated paths require compatible hardware.

* Visual Studio projects contain the production and test modules. Use the existing QSC/QSCTest configurations with matching ISA settings.
* The repository-root CMake whole-library source glob includes FrodoKEM. The modular CMake build at `Source/CMakeLists.txt` includes FrodoKEM in `FULL`; for a smaller build choose `CUSTOM` with `FRODO_SHAKE`. It includes SHAKE, CSP and utility dependencies. Existing compact and protocol profiles do not gain FrodoKEM implicitly.

```sh
cmake -S Source -B build/frodo -DQSC_PROFILE=CUSTOM -DQSC_CUSTOM_ALGORITHMS=FRODO_SHAKE -DQSC_BUILD_PROFILE_TESTS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/frodo --config Release
ctest --test-dir build/frodo -C Release --output-on-failure
cmake --install build/frodo --prefix /path/to/qsc-install
```

For an AVX2-capable target, the existing modular option `-DQSC_CPU_TARGET=AVX2` selects the AVX2-AESNI build. This does not add an AES FrodoKEM variant or a runtime ISA dispatcher. The modular CMake compiler baseline and AVX2 options are preserved; other ISA builds use the established native compiler/configuration flags. Installed CMake applications may use `find_package(QSC CONFIG REQUIRED)` and `QSC::QSC`. `QSC_CMAKE_HAS_FRODO` in generated `QSCFeatures.h` and `frodo_shake` in `QSCCapabilities.json` report compiled inclusion, not CPU suitability or certification.

Two existing full-build limitations were observed during release integration: Linux/GCC `FULL` with the modular AVX2 flags fails in the unchanged Kyber BMI2 intrinsic path; a diagnostic build with `-DCMAKE_C_FLAGS=-mbmi2` passed on a BMI2-capable host. The optional legacy root CMake `qsctest` target omits nested TLS/X.509 test sources and fails to link; the complete Visual Studio-listed test inventory was built and executed on Linux instead. These baseline issues are not changes to Frodo or release compiler settings. The Frodo-only modular scalar and AVX2 profiles both passed and installed.

## Qualification and release scope

QSCTest Section 04.11 runs FrodoKEM correctness, KAT digest, boundary, error, fallback, randomized exchange, concurrency and enabled-ISA matrix differential tests. Section 07.03 measures individual profiles for key generation, encapsulation and verified decapsulation. The CMake profile smoke suite also checks each fixed profile and the exact rejection secret in every Frodo-enabled modular build.

The original implementation was qualified against the pinned [Microsoft PQCrypto-LWEKE revision](https://github.com/microsoft/PQCrypto-LWEKE/commit/a2f9dec8917ccc3464b3378d46b140fa7353320d) and [liboqs 0.16.0](https://github.com/open-quantum-safe/liboqs/tree/5a1a854b0dc9f2141bdc771c555ee60c37950183) during FRODO-01 through FRODO-08. Reference implementations are external validation tools; their algorithm source is not included in QSC. The QRCS-PREL repository license applies to the QRCS work; commercial licensing remains separate.

Native Linux x86-64 tests established interoperability, official-vector consistency, selected compiler-level side-channel evidence, allocation cleanup and performance. On the FRODO-08 Xeon 8573C host, QSC delivered 1.08–1.12x the matched upstream AVX2 throughput and 1.23–1.32x with AVX-512; the scalar path was 0.80–0.89x upstream. These are workload-specific results, not general speed or constant-time guarantees. Compiler-specific timing/taint evidence is not a formal proof. Native Windows/MSVC, ARM64/NEON runtime (including performance), macOS/BSD and big-endian qualification remain separate gates; ARM64 object-level and model checks are not native execution. The final ISO text review and any commercial IP clearance remain outstanding. Do not present these tests as NIST ACVP, FIPS validation, ISO certification or an independent security audit.

See the release qualification records for exact tested revisions, platform details, full result logs and remaining gates.
