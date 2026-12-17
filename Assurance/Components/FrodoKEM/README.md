# QSA-07B | FrodoKEM-SHAKE Native Conformance

Source baseline: `0b0971465700d73aa1bc27854e97826b07871cbf`.

## Scope

Salted FrodoKEM-640-SHAKE, 976-SHAKE and 1344-SHAKE. The parameter-qualified APIs and all three configured generic API selections are tested. No AES-based FrodoKEM variants are claimed.

The harness reuses the existing QSC test suite's reference-derived KAT digests. Their source is microsoft/PQCrypto-LWEKE commit `a2f9dec8917ccc3464b3378d46b140fa7353320d`, documented in `Source/QSCTest/frodo_test.c`. Release configurations execute all 100 KAT records per parameter; sanitizer configurations execute the first 10, plus a generic API KAT for each selected parameter. Exact size assertions, deterministic and callback API conformance, output guards and valid decapsulation are included. This campaign does not establish independent reproduction of the reference archive or full side-channel qualification.

## Native evidence

GCC, Clang, Apple Clang and MSVC are included where supported; scalar, AVX2, AVX-512 and NEON are checked by compile-time backend guards. Native ASan/UBSan or MSVC ASan applies to the instrumented configurations. Each job records protected source verification, compiler identity, fixture source hashes, commands, logs, CPU time and evidence hashes.

Status: Execution and evidence review pending.
