/*
 * Multi-nonce VerusHash 2.2 / 2.3 scanner, see verus_multi.h.
 *
 * Every case below reads its key lanes before it writes any and writes
 * exactly two, in the reference order: when prand == prandex the second
 * write must win. Data dependent branches are replaced by computing both
 * arms and blending, as a mispredict costs more than the discarded arm.
 */
#include "verus_multi.h"

#if VERUS_MULTI_AVAILABLE

#if defined(__aarch64__)
#include "SSE2NEON.h"
#else
#include <immintrin.h>
#endif
#include <stdlib.h>
#include <string.h>

#define AI static inline __attribute__((always_inline))
#define KEY_LANES 552
#define ACC_LANE 513

typedef __m128i V;

// One nonce in flight: accumulator, per-counter buffer words, the lanes it
// has written, and its own copy of the key.
struct alignas(64) Ctx {
	V acc;
	uint64_t pad[6];
	// l0^l2, l1^l3, l2, l3, then the carry-less square of each
	V pb[8];
	// byte offsets of the two key lanes each of the 32 rounds wrote
	uint16_t joff[64];
	V key[KEY_LANES];
};

namespace {

AI V ld(const V *p) { return _mm_load_si128(p); }
AI void st(V *p, V v) { _mm_store_si128(p, v); }
AI V xr(V a, V b) { return _mm_xor_si128(a, b); }
AI V clsq(V x) { return _mm_clmulepi64_si128(x, x, 0x10); }
AI V mh(V a, V b) { return _mm_mulhrs_epi16(a, b); }
AI uint64_t lo64(V v) { return (uint64_t)_mm_cvtsi128_si64(v); }
AI V mask(uint64_t bit) { return _mm_set1_epi64x(0 - (int64_t)bit); }
// m ? b : a, per byte
AI V pick(V a, V b, V m) { return _mm_blendv_epi8(a, b, m); }

AI V *at(V *key, size_t byte_off) { return (V *)((char *)key + byte_off); }
AI size_t prand_off(uint64_t sel) { return (size_t)((sel >> 1) & 0x1ff0); }
AI size_t prandex_off(uint64_t sel) { return (size_t)((sel >> 28) & 0x1ff0); }

// |d| of the divisor a selector carries (5..2^31 wherever a remainder is taken)
AI uint64_t divisor(uint64_t sel)
{
	int64_t d = (int32_t)(uint32_t)sel;
	return (uint64_t)(d < 0 ? -d : d);
}

// floor(2^64 / d) with a single integer divide
AI uint64_t recip(uint64_t d)
{
	return UINT64_MAX / d + (UINT64_MAX % d == d - 1);
}

// C `int64 % int32` (sign of the dividend) from m = floor(2^64 / d): the
// quotient estimate is the true one or one less, so one conditional subtract
// finishes the magnitude and the dividend's sign is put back.
AI V rem_recip(uint64_t dividend, uint64_t d, uint64_t m)
{
	const uint64_t s = (uint64_t)((int64_t)dividend >> 63);
	const uint64_t n = (dividend ^ s) - s;
	const uint64_t q = (uint64_t)(((unsigned __int128)n * m) >> 64);
	uint64_t r = n - q * d;
	r -= d & (0 - (uint64_t)(r >= d));
	return _mm_cvtsi32_si128((int32_t)((r ^ s) - s));
}

// a remainder by a divisor used once
AI V rem_once(uint64_t dividend, uint64_t sel)
{
	return _mm_cvtsi32_si128((int32_t)((int64_t)dividend % (int64_t)(int32_t)(uint32_t)sel));
}

// What a case works on: the two key lanes it will write and the two buffer
// words the selector orders.
struct Round {
	V *kp, *ke;
	const V *pb;
	size_t f;
	V pf, pa;
};

AI Round round_of(V *key, const V *pb, uint64_t sel)
{
	Round r;
	r.f = (size_t)(sel & 3);
	r.kp = at(key, prand_off(sel));
	r.ke = at(key, prandex_off(sel));
	r.pb = pb;
	r.pf = ld(pb + r.f);
	r.pa = ld(pb + (r.f ^ 1));
	return r;
}

AI V sq(const Round &r, size_t i) { return ld(r.pb + 4 + i); }

AI V c00(V *key, const V *pb, uint64_t sel, V acc)
{
	const Round r = round_of(key, pb, sel);
	const V t1 = ld(r.ke);
	acc = xr(acc, clsq(xr(t1, r.pa)));
	const V w1 = xr(mh(acc, t1), t1);
	const V t12 = ld(r.kp);
	st(r.kp, w1);
	acc = xr(acc, clsq(xr(t12, r.pf)));
	st(r.ke, xr(mh(acc, t12), t12));
	return acc;
}

AI V c04(V *key, const V *pb, uint64_t sel, V acc)
{
	const Round r = round_of(key, pb, sel);
	const V t1 = ld(r.kp);
	acc = xr(acc, xr(clsq(xr(t1, r.pf)), sq(r, r.f)));
	const V w1 = xr(mh(acc, t1), t1);
	const V t12 = ld(r.ke);
	st(r.ke, w1);
	acc = xr(acc, xr(t12, r.pa));
	st(r.kp, xr(mh(acc, t12), t12));
	return acc;
}

AI V c08(V *key, const V *pb, uint64_t sel, V acc)
{
	const Round r = round_of(key, pb, sel);
	const V t1 = ld(r.ke);
	acc = xr(acc, xr(t1, r.pf));
	const V w1 = xr(mh(acc, t1), t1);
	const V t12 = ld(r.kp);
	st(r.kp, w1);
	acc = xr(acc, xr(clsq(xr(t12, r.pa)), sq(r, r.f ^ 1)));
	st(r.ke, xr(mh(acc, t12), t12));
	return acc;
}

AI V c0c(V *key, const V *pb, uint64_t sel, V acc)
{
	const Round r = round_of(key, pb, sel);
	const V t1 = ld(r.kp);
	acc = xr(acc, xr(t1, r.pa));
	const uint64_t dv = lo64(acc);
	acc = xr(acc, rem_once(dv, sel));
	const V w1 = xr(mh(acc, t1), t1);
	const V t12 = ld(r.ke);
	st(r.ke, w1);
	const V odd = xr(acc, xr(clsq(xr(t12, r.pf)), sq(r, r.f)));
	const V even = xr(acc, r.pf);
	const V m = mask(dv & 1);
	st(r.kp, pick(t12, xr(mh(odd, t12), t12), m));
	return pick(even, odd, m);
}

AI V c10(V *key, const V *pb, uint64_t sel, V acc)
{
	const Round r = round_of(key, pb, sel);
	const V a1 = ld(r.kp);
	V s0 = _mm_aesenc_si128(r.pa, a1);
	V s1 = _mm_aesenc_si128(r.pf, ld(r.kp + 1));
	size_t g = 2;
	for (;;) {
		s0 = _mm_aesenc_si128(s0, ld(r.kp + g));
		s1 = _mm_aesenc_si128(s1, ld(r.kp + g + 1));
		const V t = _mm_unpacklo_epi32(s0, s1);
		s1 = _mm_unpackhi_epi32(s0, s1);
		s0 = t;
		if (g == 10)
			break;
		s0 = _mm_aesenc_si128(s0, ld(r.kp + g + 2));
		s1 = _mm_aesenc_si128(s1, ld(r.kp + g + 3));
		g += 4;
	}
	acc = xr(acc, xr(s0, s1));
	const V a3 = xr(a1, mh(acc, a1));
	const V a4 = ld(r.ke);
	st(r.ke, a3);
	st(r.kp, a4);
	return acc;
}

// Shuffle controls that spread byte j (rows 0..8) or byte 8 + j (rows 8..16)
// of a vector over all sixteen bytes.
struct alignas(64) Spread { uint8_t t[16][16]; };
static const Spread SPREAD = { {
	{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}, {1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
	{2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2}, {3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3},
	{4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4}, {5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5},
	{6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6}, {7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7},
	{8,8,8,8,8,8,8,8,8,8,8,8,8,8,8,8}, {9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9},
	{10,10,10,10,10,10,10,10,10,10,10,10,10,10,10,10}, {11,11,11,11,11,11,11,11,11,11,11,11,11,11,11,11},
	{12,12,12,12,12,12,12,12,12,12,12,12,12,12,12,12}, {13,13,13,13,13,13,13,13,13,13,13,13,13,13,13,13},
	{14,14,14,14,14,14,14,14,14,14,14,14,14,14,14,14}, {15,15,15,15,15,15,15,15,15,15,15,15,15,15,15,15},
} };

// The pass arms of a 0x14 / 0x18 round as byte masks, so a pass picks its arm
// and buffer word with two shuffles instead of scalar bit tests.
// Low qword, byte j: all-ones when the pass with j passes left takes the first
// arm (selector bit 28 + j). High qword, byte j: all-ones when that pass uses
// the other buffer word, bit ^ (j & 1).
AI V arms(uint64_t sel)
{
	const uint64_t bits = (sel >> 28) & 0xff;
	const V both = _mm_cvtsi32_si128((int)(bits | ((bits ^ 0xaa) << 8)));
	const V each = _mm_setr_epi8(0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1);
	const V bit = _mm_set1_epi64x((int64_t)0x8040201008040201ULL);
	return _mm_cmpeq_epi8(_mm_and_si128(_mm_shuffle_epi8(both, each), bit), bit);
}

// (arm mask, buffer word) of the pass with rem passes left
AI void pass(const Round &r, V b, V d, uint64_t rem, V &arm, V &pv)
{
	const V *ctl = (const V *)SPREAD.t;
	arm = _mm_shuffle_epi8(b, ld(ctl + rem));
	const V other = _mm_shuffle_epi8(b, ld(ctl + 8 + rem));
	pv = xr(r.pf, _mm_and_si128(d, other));
}

AI V c14(V *key, const V *pb, uint64_t sel, V acc)
{
	const Round r = round_of(key, pb, sel);
	const uint64_t rounds = sel >> 61;
	const V b = arms(sel);
	const V d = xr(r.pf, r.pa);
	const V a1 = ld(r.kp);
	V k = a1;
	size_t aoff = 0;
	uint64_t p = 0;
	for (;;) {
		V arm, pv;
		pass(r, b, d, rounds - p, arm, pv);
		const V cl = clsq(xr(k, pv));
		// the AES arm, on the round keys it would use if it were taken
		const V *rk = r.kp + p + 1 + aoff;
		V s0 = _mm_aesenc_si128(k, ld(rk));
		V s1 = _mm_aesenc_si128(pv, ld(rk + 1));
		s0 = _mm_aesenc_si128(s0, ld(rk + 2));
		s1 = _mm_aesenc_si128(s1, ld(rk + 3));
		const V ae = xr(_mm_unpacklo_epi32(s0, s1), _mm_unpackhi_epi32(s0, s1));
		acc = xr(acc, pick(ae, cl, arm));
		aoff += 4 * (1 - ((sel >> (28 + (rounds - p))) & 1));
		if (p == rounds)
			break;
		p++;
		k = ld(r.kp + p);
	}
	const V a3 = xr(a1, mh(acc, a1));
	const V a4 = ld(r.ke);
	st(r.ke, a3);
	st(r.kp, a4);
	return acc;
}

AI V c18(V *key, const V *pb, uint64_t sel, V acc)
{
	const Round r = round_of(key, pb, sel);
	// the passes walk 8 consecutive lanes from kp: pull both cache lines in
	_mm_prefetch((const char *)r.kp, _MM_HINT_T0);
	_mm_prefetch((const char *)(r.kp + 4), _MM_HINT_T0);
	const uint64_t rounds = sel >> 61;
	const uint64_t dv = divisor(sel);
	const uint64_t m = recip(dv);
	const V b = arms(sel);
	const V d = xr(r.pf, r.pa);
	uint64_t p = 0;
	V onekey;
	for (;;) {
		V arm, pv;
		pass(r, b, d, rounds - p, arm, pv);
		const V v = xr(ld(r.kp + p), pv);
		const V rr = rem_recip(lo64(v), dv, m);
		const V cl = clsq(v);
		acc = xr(acc, pick(mh(acc, cl), rr, arm));
		if (p == rounds) {
			onekey = pick(cl, v, arm);
			break;
		}
		p++;
	}
	const V a3 = ld(r.ke);
	st(r.ke, onekey);
	st(r.kp, xr(a3, acc));
	return acc;
}

AI V c1c(V *key, const V *pb, uint64_t sel, V acc)
{
	const Round r = round_of(key, pb, sel);
	const V t2 = ld(r.ke);
	acc = xr(acc, clsq(xr(r.pf, t2)));
	const V a2 = xr(mh(acc, t2), t2);
	const V a3 = ld(r.kp);
	st(r.kp, a2);
	acc = xr(acc, xr(a3, r.pa));
	st(r.ke, xr(mh(acc, a3), a3));
	return acc;
}

// VerusHash 2.3's extra step: every round ends with two more carry-less
// products over all four buffer words and the two key lanes just written.
AI V v23_step(V *key, const V *pb, uint64_t sel, uint64_t r, V acc)
{
	const size_t pi = (size_t)(sel & 3);
	const V p = ld(pb + pi), q = ld(pb + (pi ^ 1));
	const V px = ld(pb + (pi ^ 2)), qx = ld(pb + (pi ^ 3));
	const V rcst = _mm_set_epi64x(-1, (int64_t)(r + 1));
	const V addp = xr(xr(p, qx), xr(ld(at(key, prand_off(sel))), ld(at(key, prandex_off(sel)))));
	const V clp = clsq(addp);
	const V p2 = xr(xr(p, clp), rcst);
	const V clq = clsq(xr(xr(q, px), p2));
	return xr(acc, xr(xr(clp, clq), rcst));
}

template <int C>
AI V run_case(V *key, const V *pb, uint64_t sel, V acc)
{
	switch (C) {
	case 0: return c00(key, pb, sel, acc);
	case 1: return c04(key, pb, sel, acc);
	case 2: return c08(key, pb, sel, acc);
	case 3: return c0c(key, pb, sel, acc);
	case 4: return c10(key, pb, sel, acc);
	case 5: return c14(key, pb, sel, acc);
	case 6: return c18(key, pb, sel, acc);
	default: return c1c(key, pb, sel, acc);
	}
}

// One case over the contexts a round sorted into it.
template <int C, bool V23>
static __attribute__((noinline)) void case_loop(Ctx *ctx, const uint8_t *idx, int cnt, int r)
{
	for (int j = 0; j < cnt; j++) {
		Ctx *x = ctx + idx[j];
		V acc = x->acc;
		const uint64_t sel = lo64(acc);
		x->joff[2 * r] = (uint16_t)prand_off(sel);
		x->joff[2 * r + 1] = (uint16_t)prandex_off(sel);
		acc = run_case<C>(x->key, x->pb, sel, acc);
		if (V23)
			acc = v23_step(x->key, x->pb, sel, (uint64_t)r, acc);
		x->acc = acc;
	}
}

// Eight counters of eight bits in one register: where the next context of
// case k goes, and the count of each case afterwards.
struct Packed {
	uint64_t v;
	// the slot for a context whose selector is sel: row k of 256 entries
	inline __attribute__((always_inline)) size_t place(uint64_t sel)
	{
		const unsigned sh = (unsigned)((sel << 1) & 0x38);
		const size_t slot = ((size_t)sh << 5) + (size_t)((v >> sh) & 0xff);
		v += 1ULL << sh;
		return slot;
	}
	inline __attribute__((always_inline)) int count(int k) const { return (int)((v >> (8 * k)) & 0xff); }
};

AI Packed sort_round(Ctx *ctx, int n, uint8_t *idx)
{
	Packed p = { 0 };
	for (int c = 0; c < n; c++)
		idx[p.place(lo64(ctx[c].acc))] = (uint8_t)c;
	return p;
}

} // namespace

struct VerusMulti {
	int n;
	bool v2_3;
	Ctx *ctx;
	// the pristine job key and what it was loaded with
	V *master;
	V l[4];
	V pb1, pc1, pc3, keep2;
};

VerusMulti *verus_multi_create(int in_flight)
{
	if (in_flight < 1 || in_flight > VERUS_MULTI_MAX_IN_FLIGHT)
		return NULL;
	VerusMulti *vm = (VerusMulti *)calloc(1, sizeof(VerusMulti));
	if (!vm)
		return NULL;
	vm->n = in_flight;
	if (posix_memalign((void **)&vm->ctx, 4096, sizeof(Ctx) * (size_t)in_flight) ||
		posix_memalign((void **)&vm->master, 64, sizeof(V) * KEY_LANES)) {
		verus_multi_destroy(vm);
		return NULL;
	}
	memset(vm->ctx, 0, sizeof(Ctx) * (size_t)in_flight);
	return vm;
}

void verus_multi_destroy(VerusMulti *vm)
{
	if (!vm)
		return;
	free(vm->ctx);
	free(vm->master);
	free(vm);
}

int verus_multi_in_flight(const VerusMulti *vm) { return vm->n; }

void verus_multi_load(VerusMulti *vm, const unsigned char *half, const unsigned char *nonce_space,
	const void *key, bool v2_3)
{
	vm->v2_3 = v2_3;
	memcpy(vm->master, key, sizeof(V) * KEY_LANES);

	// the 64 byte buffer exactly as Verus2hash() builds it, counter zero
	alignas(16) unsigned char buf[64];
	memcpy(buf, half, 64);
	const V fill1 = _mm_shuffle_epi8(_mm_loadu_si128((const V *)buf),
		_mm_setr_epi8(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0));
	_mm_storeu_si128((V *)(buf + 48), fill1);
	buf[47] = buf[0];
	memcpy(buf + 32, nonce_space, 11);
	memset(buf + 32 + 11, 0, 4);
	for (int i = 0; i < 4; i++)
		vm->l[i] = _mm_loadu_si128((const V *)(buf + 16 * i));

	vm->pb1 = xr(vm->l[1], vm->l[3]);
	vm->pc1 = clsq(vm->pb1);
	vm->pc3 = clsq(vm->l[3]);
	// lane 2 bytes below 15 keep the nonce, byte 15 takes the intermediate
	vm->keep2 = _mm_setr_epi8(-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);

	for (int c = 0; c < vm->n; c++) {
		Ctx *x = vm->ctx + c;
		memcpy(x->key, vm->master, sizeof(V) * KEY_LANES);
		x->pb[1] = vm->pb1;
		x->pb[3] = vm->l[3];
		x->pb[5] = vm->pc1;
		x->pb[7] = vm->pc3;
	}
}

namespace {

// MIX4 of Haraka-512
#define MIX4(s0, s1, s2, s3) do { \
	const V t_ = _mm_unpacklo_epi32(s0, s1); \
	s0 = _mm_unpackhi_epi32(s0, s1); \
	s1 = _mm_unpacklo_epi32(s2, s3); \
	s2 = _mm_unpackhi_epi32(s2, s3); \
	s3 = _mm_unpacklo_epi32(s0, s2); \
	s0 = _mm_unpackhi_epi32(s0, s2); \
	s2 = _mm_unpackhi_epi32(s1, t_); \
	s1 = _mm_unpacklo_epi32(s1, t_); \
} while (0)

// Keyed Haraka-512 over the forty key lanes at rc; the 32 byte truncated
// digest goes to out.
AI void haraka_keyed(const V *rc, const V in[4], uint32_t *out)
{
	V s0 = in[0], s1 = in[1], s2 = in[2], s3 = in[3];
	for (int g = 0; g < 40; g += 8) {
		s0 = _mm_aesenc_si128(s0, ld(rc + g));
		s1 = _mm_aesenc_si128(s1, ld(rc + g + 1));
		s2 = _mm_aesenc_si128(s2, ld(rc + g + 2));
		s3 = _mm_aesenc_si128(s3, ld(rc + g + 3));
		s0 = _mm_aesenc_si128(s0, ld(rc + g + 4));
		s1 = _mm_aesenc_si128(s1, ld(rc + g + 5));
		s2 = _mm_aesenc_si128(s2, ld(rc + g + 6));
		s3 = _mm_aesenc_si128(s3, ld(rc + g + 7));
		MIX4(s0, s1, s2, s3);
	}
	V *o = (V *)out;
	_mm_storeu_si128(o, _mm_unpackhi_epi64(xr(s0, in[0]), xr(s1, in[1])));
	_mm_storeu_si128(o + 1, _mm_unpacklo_epi64(xr(s2, in[2]), xr(s3, in[3])));
}

// precompReduction64(acc ^ lazyLengthHash(1024, 64))
AI uint64_t reduce(V acc)
{
	const V a = xr(acc, _mm_cvtsi64_si128(0x10000));
	const V q2 = _mm_clmulepi64_si128(a, _mm_cvtsi64_si128(0x1b), 0x01);
	const V tab = _mm_setr_epi8(0, 27, 54, 45, 108, 119, 90, 65, (char)216, (char)195, (char)238,
		(char)245, (char)180, (char)175, (char)130, (char)153);
	const V q3 = _mm_shuffle_epi8(tab, _mm_srli_si128(q2, 8));
	return lo64(xr(q3, xr(q2, a)));
}

template <bool V23>
static void batch(VerusMulti *vm, uint32_t first, int n, uint32_t out[][8])
{
	Ctx *ctx = vm->ctx;
	for (int c = 0; c < n; c++) {
		Ctx *x = ctx + c;
		const uint64_t hi = (uint64_t)(first + (uint32_t)c) << 24;
		const V l2 = _mm_or_si128(vm->l[2], _mm_set_epi64x((int64_t)hi, 0));
		const V p0 = xr(vm->l[0], l2);
		x->pb[0] = p0;
		x->pb[2] = l2;
		x->pb[4] = clsq(p0);
		x->pb[6] = clsq(l2);
		x->acc = vm->master[ACC_LANE];
	}

	uint8_t idx[8 * 256];
	for (int r = 0; r < 32; r++) {
		const Packed p = sort_round(ctx, n, idx);
		case_loop<0, V23>(ctx, idx, p.count(0), r);
		case_loop<1, V23>(ctx, idx + 256, p.count(1), r);
		case_loop<2, V23>(ctx, idx + 2 * 256, p.count(2), r);
		case_loop<3, V23>(ctx, idx + 3 * 256, p.count(3), r);
		case_loop<4, V23>(ctx, idx + 4 * 256, p.count(4), r);
		case_loop<5, V23>(ctx, idx + 5 * 256, p.count(5), r);
		case_loop<6, V23>(ctx, idx + 6 * 256, p.count(6), r);
		case_loop<7, V23>(ctx, idx + 7 * 256, p.count(7), r);
	}

	for (int c = 0; c < n; c++) {
		Ctx *x = ctx + c;
		const uint64_t inter = reduce(x->acc);
		const V l2 = ld(x->pb + 2);
		// the intermediate repeats over the bytes after the nonce
		const V hin[4] = {
			vm->l[0], vm->l[1],
			pick(_mm_set1_epi64x((int64_t)((inter << 56) | (inter >> 8))), l2, vm->keep2),
			_mm_set1_epi64x((int64_t)((inter >> 8) | (inter << 56))),
		};
		haraka_keyed(x->key + (inter & 511), hin, out[c]);
		// put back the 64 lanes this hash wrote
		for (int i = 0; i < 64; i++) {
			const size_t a = x->joff[i];
			st(at(x->key, a), ld(at(vm->master, a)));
		}
	}
}

} // namespace

void verus_multi_run(VerusMulti *vm, uint32_t first, int n, uint32_t out[][8])
{
	if (vm->v2_3)
		batch<true>(vm, first, n, out);
	else
		batch<false>(vm, first, n, out);
}

#endif // VERUS_MULTI_AVAILABLE
