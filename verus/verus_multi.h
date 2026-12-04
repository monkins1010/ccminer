/*
 * Multi-nonce VerusHash 2.2 / 2.3 scanner for x86-64 (AES-NI, PCLMULQDQ, SSE4.1).
 *
 * Instead of hashing one nonce start to finish, a thread keeps N nonces in
 * flight. Each nonce owns a private copy of the 8832 byte key and a journal of
 * the lanes it wrote, so the key is repaired by copying back just those lanes
 * from the pristine job key. Every round the nonces are sorted by the CLHash
 * case their selector picks and each case runs as a tight loop over its
 * nonces: no unpredictable indirect branch per round, and the independent
 * dependency chains of the nonces overlap in the out-of-order core.
 *
 * Result digests are bit-identical to Verus2hash() in verusscan.cpp.
 */
#ifndef VERUS_MULTI_H
#define VERUS_MULTI_H

#include <stdint.h>

// x86-64 with AES-NI/PCLMULQDQ/SSE4.1, or AArch64 with the crypto extensions
// (AES, PMULL) through SSE2NEON.
#if (defined(__x86_64__) && defined(__AES__) && defined(__PCLMUL__) && defined(__SSE4_1__) \
	&& defined(__SIZEOF_INT128__) && !defined(ARM)) \
	|| (defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO))
#define VERUS_MULTI_AVAILABLE 1
#else
#define VERUS_MULTI_AVAILABLE 0
#endif

#if VERUS_MULTI_AVAILABLE

#define VERUS_MULTI_MAX_IN_FLIGHT 255

struct VerusMulti;

// in_flight nonces per batch (1..VERUS_MULTI_MAX_IN_FLIGHT); NULL on failure.
VerusMulti *verus_multi_create(int in_flight);
void verus_multi_destroy(VerusMulti *vm);
int verus_multi_in_flight(const VerusMulti *vm);

// Prepare a job. blockhash_half is the 64 byte VerusHashHalf() result,
// nonce_space the 15 byte nonce area (the 32 bit counter at offset 11 is
// ignored), key the 8832 byte generated CLHash key, v2_3 selects 2.3.
void verus_multi_load(VerusMulti *vm, const unsigned char *blockhash_half,
	const unsigned char *nonce_space, const void *key, bool v2_3);

// Hash counters first .. first+n-1 (n <= in_flight). out[i] receives the 32
// byte digest of counter first+i.
void verus_multi_run(VerusMulti *vm, uint32_t first, int n, uint32_t out[][8]);

#endif // VERUS_MULTI_AVAILABLE
#endif // VERUS_MULTI_H
