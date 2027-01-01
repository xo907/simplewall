// simplewall
// Copyright (c) 2016-2026 Henry++
// WireGuard cryptography primitives (X25519, BLAKE2s, ChaCha20-Poly1305, XChaCha20-Poly1305, TAI64N, Base64)

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "wg_crypto.h"

#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#endif

//
// Little-endian / big-endian helpers
//

static inline uint32_t wg_load32_le (
	const uint8_t *p
)
{
	return ((uint32_t)p[0]) |
		((uint32_t)p[1] << 8) |
		((uint32_t)p[2] << 16) |
		((uint32_t)p[3] << 24);
}

static inline void wg_store32_le (
	uint8_t *p,
	uint32_t v
)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
	p[2] = (uint8_t)((v >> 16) & 0xFFu);
	p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void wg_store64_le (
	uint8_t *p,
	uint64_t v
)
{
	wg_store32_le (p, (uint32_t)(v & 0xFFFFFFFFu));
	wg_store32_le (p + 4, (uint32_t)(v >> 32));
}

static inline void wg_store32_be (
	uint8_t *p,
	uint32_t v
)
{
	p[0] = (uint8_t)((v >> 24) & 0xFFu);
	p[1] = (uint8_t)((v >> 16) & 0xFFu);
	p[2] = (uint8_t)((v >> 8) & 0xFFu);
	p[3] = (uint8_t)(v & 0xFFu);
}

static inline void wg_store64_be (
	uint8_t *p,
	uint64_t v
)
{
	wg_store32_be (p, (uint32_t)(v >> 32));
	wg_store32_be (p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

static inline uint32_t wg_rotl32 (
	uint32_t v,
	unsigned int n
)
{
	return (v << n) | (v >> (32u - n));
}

static inline uint32_t wg_rotr32 (
	uint32_t v,
	unsigned int n
)
{
	return (v >> n) | (v << (32u - n));
}

//
// Constant-time utilities
//

void wg_memzero (
	void *ptr,
	size_t len
)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	if (!p || !len)
		return;

	while (len--)
		*p++ = 0;
}

bool wg_memcmp_ct (
	const void *a,
	const void *b,
	size_t len
)
{
	const uint8_t *pa = (const uint8_t *)a;
	const uint8_t *pb = (const uint8_t *)b;
	uint8_t diff = 0;

	for (size_t i = 0; i < len; i++)
		diff |= (uint8_t)(pa[i] ^ pb[i]);

	return (diff == 0);
}

bool wg_is_zero (
	const uint8_t *buf,
	size_t len
)
{
	uint8_t acc = 0;

	for (size_t i = 0; i < len; i++)
		acc |= buf[i];

	return (acc == 0);
}

//
// Curve25519 / X25519 (RFC 7748, constant-time 16-limb field arithmetic)
//

typedef int64_t wg_gf[16];

static const wg_gf WG_GF_121665 = {0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

static void gf_carry (
	wg_gf o
)
{
	int64_t c;

	for (int i = 0; i < 16; i++)
	{
		o[i] += (1LL << 16);
		c = o[i] >> 16;
		o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
		o[i] -= c * 65536LL;
	}
}

static void gf_sel25519 (
	wg_gf p,
	wg_gf q,
	int b
)
{
	int64_t t;
	int64_t c = ~(int64_t)(b - 1);

	for (int i = 0; i < 16; i++)
	{
		t = c & (p[i] ^ q[i]);
		p[i] ^= t;
		q[i] ^= t;
	}
}

static void gf_pack (
	uint8_t o[32],
	const wg_gf n
)
{
	wg_gf m, t;

	for (int i = 0; i < 16; i++)
		t[i] = n[i];

	gf_carry (t);
	gf_carry (t);
	gf_carry (t);

	for (int j = 0; j < 2; j++)
	{
		m[0] = t[0] - 0xFFED;

		for (int i = 1; i < 15; i++)
		{
			m[i] = t[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
			m[i - 1] &= 0xFFFF;
		}

		m[15] = t[15] - 0x7FFF - ((m[14] >> 16) & 1);
		int b = (int)((m[15] >> 16) & 1);
		m[14] &= 0xFFFF;
		gf_sel25519 (t, m, 1 - b);
	}

	for (int i = 0; i < 16; i++)
	{
		o[2 * i] = (uint8_t)(t[i] & 0xFF);
		o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xFF);
	}
}

static void gf_unpack (
	wg_gf o,
	const uint8_t n[32]
)
{
	for (int i = 0; i < 16; i++)
		o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);

	o[15] &= 0x7FFF;
}

static void gf_add (
	wg_gf o,
	const wg_gf a,
	const wg_gf b
)
{
	for (int i = 0; i < 16; i++)
		o[i] = a[i] + b[i];
}

static void gf_sub (
	wg_gf o,
	const wg_gf a,
	const wg_gf b
)
{
	for (int i = 0; i < 16; i++)
		o[i] = a[i] - b[i];
}

static void gf_mul (
	wg_gf o,
	const wg_gf a,
	const wg_gf b
)
{
	int64_t t[31];

	for (int i = 0; i < 31; i++)
		t[i] = 0;

	for (int i = 0; i < 16; i++)
	{
		for (int j = 0; j < 16; j++)
			t[i + j] += a[i] * b[j];
	}

	for (int i = 0; i < 15; i++)
		t[i] += 38 * t[i + 16];

	for (int i = 0; i < 16; i++)
		o[i] = t[i];

	gf_carry (o);
	gf_carry (o);
}

static void gf_sq (
	wg_gf o,
	const wg_gf a
)
{
	gf_mul (o, a, a);
}

static void gf_inv (
	wg_gf o,
	const wg_gf i
)
{
	wg_gf c;

	for (int a = 0; a < 16; a++)
		c[a] = i[a];

	for (int a = 253; a >= 0; a--)
	{
		gf_sq (c, c);

		if (a != 2 && a != 4)
			gf_mul (c, c, i);
	}

	for (int a = 0; a < 16; a++)
		o[a] = c[a];
}

void wg_x25519_clamp (
	uint8_t key[WG_KEY_LEN]
)
{
	key[0] &= 248u;
	key[31] &= 127u;
	key[31] |= 64u;
}

bool wg_x25519 (
	uint8_t out[WG_KEY_LEN],
	const uint8_t scalar[WG_KEY_LEN],
	const uint8_t point[WG_KEY_LEN]
)
{
	uint8_t z[32];
	wg_gf x, a, b, c, d, e, f;

	memcpy (z, scalar, 32);
	wg_x25519_clamp (z);

	gf_unpack (x, point);

	for (int i = 0; i < 16; i++)
	{
		b[i] = x[i];
		a[i] = 0;
		c[i] = 0;
		d[i] = 0;
	}

	a[0] = 1;
	d[0] = 1;

	for (int i = 254; i >= 0; i--)
	{
		int r = (z[i >> 3] >> (i & 7)) & 1;

		gf_sel25519 (a, b, r);
		gf_sel25519 (c, d, r);

		gf_add (e, a, c);
		gf_sub (a, a, c);
		gf_add (c, b, d);
		gf_sub (b, b, d);

		gf_sq (d, e);
		gf_sq (f, a);
		gf_mul (a, c, a);
		gf_mul (c, b, e);

		gf_add (e, a, c);
		gf_sub (a, a, c);
		gf_sq (b, a);
		gf_sub (c, d, f);
		gf_mul (a, c, WG_GF_121665);
		gf_add (a, a, d);
		gf_mul (c, c, a);
		gf_mul (a, d, f);
		gf_mul (d, b, x);
		gf_sq (b, e);

		gf_sel25519 (a, b, r);
		gf_sel25519 (c, d, r);
	}

	gf_inv (c, c);
	gf_mul (a, a, c);
	gf_pack (out, a);

	wg_memzero (z, sizeof (z));

	return !wg_is_zero (out, WG_KEY_LEN);
}

void wg_x25519_public_key (
	uint8_t pub[WG_KEY_LEN],
	const uint8_t priv[WG_KEY_LEN]
)
{
	static const uint8_t basepoint[WG_KEY_LEN] = {9};

	wg_x25519 (pub, priv, basepoint);
}

//
// BLAKE2s (RFC 7693)
//

static const uint32_t BLAKE2S_IV[8] = {
	0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
	0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

static const uint8_t BLAKE2S_SIGMA[10][16] = {
	{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
	{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
	{ 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
	{ 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
	{ 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
	{ 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
	{ 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
	{ 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
	{ 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
	{ 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 }
};

#define BLAKE2S_G(r, i, a, b, c, d) \
	do { \
		a = a + b + m[BLAKE2S_SIGMA[r][2 * (i) + 0]]; \
		d = wg_rotr32 (d ^ a, 16); \
		c = c + d; \
		b = wg_rotr32 (b ^ c, 12); \
		a = a + b + m[BLAKE2S_SIGMA[r][2 * (i) + 1]]; \
		d = wg_rotr32 (d ^ a, 8); \
		c = c + d; \
		b = wg_rotr32 (b ^ c, 7); \
	} while (0)

static void blake2s_compress (
	PWG_BLAKE2S_CTX ctx,
	const uint8_t block[64]
)
{
	uint32_t m[16];
	uint32_t v[16];

	for (int i = 0; i < 16; i++)
		m[i] = wg_load32_le (block + i * 4);

	for (int i = 0; i < 8; i++)
		v[i] = ctx->h[i];

	v[8] = BLAKE2S_IV[0];
	v[9] = BLAKE2S_IV[1];
	v[10] = BLAKE2S_IV[2];
	v[11] = BLAKE2S_IV[3];
	v[12] = BLAKE2S_IV[4] ^ ctx->t[0];
	v[13] = BLAKE2S_IV[5] ^ ctx->t[1];
	v[14] = BLAKE2S_IV[6] ^ ctx->f[0];
	v[15] = BLAKE2S_IV[7] ^ ctx->f[1];

	for (int r = 0; r < 10; r++)
	{
		BLAKE2S_G (r, 0, v[0], v[4], v[8], v[12]);
		BLAKE2S_G (r, 1, v[1], v[5], v[9], v[13]);
		BLAKE2S_G (r, 2, v[2], v[6], v[10], v[14]);
		BLAKE2S_G (r, 3, v[3], v[7], v[11], v[15]);
		BLAKE2S_G (r, 4, v[0], v[5], v[10], v[15]);
		BLAKE2S_G (r, 5, v[1], v[6], v[11], v[12]);
		BLAKE2S_G (r, 6, v[2], v[7], v[8], v[13]);
		BLAKE2S_G (r, 7, v[3], v[4], v[9], v[14]);
	}

	for (int i = 0; i < 8; i++)
		ctx->h[i] ^= v[i] ^ v[i + 8];
}

static void blake2s_inc_counter (
	PWG_BLAKE2S_CTX ctx,
	uint32_t inc
)
{
	ctx->t[0] += inc;

	if (ctx->t[0] < inc)
		ctx->t[1] += 1;
}

void wg_blake2s_init (
	PWG_BLAKE2S_CTX ctx,
	size_t outlen,
	const uint8_t *key,
	size_t keylen
)
{
	memset (ctx, 0, sizeof (*ctx));

	for (int i = 0; i < 8; i++)
		ctx->h[i] = BLAKE2S_IV[i];

	ctx->h[0] ^= 0x01010000u ^ ((uint32_t)keylen << 8) ^ (uint32_t)outlen;
	ctx->outlen = outlen;

	if (key && keylen > 0)
	{
		uint8_t block[64];

		memset (block, 0, sizeof (block));
		memcpy (block, key, keylen > 64 ? 64 : keylen);
		wg_blake2s_update (ctx, block, 64);
		wg_memzero (block, sizeof (block));
	}
}

void wg_blake2s_update (
	PWG_BLAKE2S_CTX ctx,
	const uint8_t *in,
	size_t inlen
)
{
	if (!in || !inlen)
		return;

	if (ctx->buflen + inlen > 64)
	{
		size_t fill = 64 - ctx->buflen;

		memcpy (ctx->buf + ctx->buflen, in, fill);
		blake2s_inc_counter (ctx, 64);
		blake2s_compress (ctx, ctx->buf);
		ctx->buflen = 0;
		in += fill;
		inlen -= fill;

		while (inlen > 64)
		{
			blake2s_inc_counter (ctx, 64);
			blake2s_compress (ctx, in);
			in += 64;
			inlen -= 64;
		}
	}

	memcpy (ctx->buf + ctx->buflen, in, inlen);
	ctx->buflen += inlen;
}

void wg_blake2s_final (
	PWG_BLAKE2S_CTX ctx,
	uint8_t *out
)
{
	uint8_t buffer[32];

	blake2s_inc_counter (ctx, (uint32_t)ctx->buflen);
	ctx->f[0] = 0xFFFFFFFFu;

	if (ctx->buflen < 64)
		memset (ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);

	blake2s_compress (ctx, ctx->buf);

	for (int i = 0; i < 8; i++)
		wg_store32_le (buffer + i * 4, ctx->h[i]);

	memcpy (out, buffer, ctx->outlen);
	wg_memzero (ctx, sizeof (*ctx));
	wg_memzero (buffer, sizeof (buffer));
}

void wg_blake2s (
	uint8_t *out,
	size_t outlen,
	const uint8_t *key,
	size_t keylen,
	const uint8_t *in,
	size_t inlen
)
{
	WG_BLAKE2S_CTX ctx;

	wg_blake2s_init (&ctx, outlen, key, keylen);
	wg_blake2s_update (&ctx, in, inlen);
	wg_blake2s_final (&ctx, out);
}

void wg_blake2s_2 (
	uint8_t out[WG_HASH_LEN],
	const uint8_t *in1,
	size_t in1_len,
	const uint8_t *in2,
	size_t in2_len
)
{
	WG_BLAKE2S_CTX ctx;

	wg_blake2s_init (&ctx, WG_HASH_LEN, NULL, 0);
	wg_blake2s_update (&ctx, in1, in1_len);
	wg_blake2s_update (&ctx, in2, in2_len);
	wg_blake2s_final (&ctx, out);
}

void wg_hmac_blake2s (
	uint8_t out[WG_HASH_LEN],
	const uint8_t *key,
	size_t keylen,
	const uint8_t *in,
	size_t inlen
)
{
	WG_BLAKE2S_CTX ctx;
	uint8_t x_key[64];
	uint8_t i_hash[WG_HASH_LEN];

	memset (x_key, 0, sizeof (x_key));

	if (keylen > 64)
	{
		wg_blake2s (x_key, WG_HASH_LEN, NULL, 0, key, keylen);
	}
	else if (key && keylen > 0)
	{
		memcpy (x_key, key, keylen);
	}

	for (size_t i = 0; i < 64; i++)
		x_key[i] ^= 0x36u;

	wg_blake2s_init (&ctx, WG_HASH_LEN, NULL, 0);
	wg_blake2s_update (&ctx, x_key, 64);
	wg_blake2s_update (&ctx, in, inlen);
	wg_blake2s_final (&ctx, i_hash);

	for (size_t i = 0; i < 64; i++)
		x_key[i] ^= (0x36u ^ 0x5Cu);

	wg_blake2s_init (&ctx, WG_HASH_LEN, NULL, 0);
	wg_blake2s_update (&ctx, x_key, 64);
	wg_blake2s_update (&ctx, i_hash, WG_HASH_LEN);
	wg_blake2s_final (&ctx, out);

	wg_memzero (x_key, sizeof (x_key));
	wg_memzero (i_hash, sizeof (i_hash));
}

void wg_kdf1 (
	uint8_t t1[WG_HASH_LEN],
	const uint8_t key[WG_HASH_LEN],
	const uint8_t *input,
	size_t input_len
)
{
	uint8_t secret[WG_HASH_LEN];
	uint8_t one = 1;

	wg_hmac_blake2s (secret, key, WG_HASH_LEN, input, input_len);
	wg_hmac_blake2s (t1, secret, WG_HASH_LEN, &one, 1);
	wg_memzero (secret, sizeof (secret));
}

void wg_kdf2 (
	uint8_t t1[WG_HASH_LEN],
	uint8_t t2[WG_HASH_LEN],
	const uint8_t key[WG_HASH_LEN],
	const uint8_t *input,
	size_t input_len
)
{
	uint8_t secret[WG_HASH_LEN];
	uint8_t buf[WG_HASH_LEN + 1];
	uint8_t one = 1;

	wg_hmac_blake2s (secret, key, WG_HASH_LEN, input, input_len);
	wg_hmac_blake2s (t1, secret, WG_HASH_LEN, &one, 1);

	memcpy (buf, t1, WG_HASH_LEN);
	buf[WG_HASH_LEN] = 2;
	wg_hmac_blake2s (t2, secret, WG_HASH_LEN, buf, sizeof (buf));

	wg_memzero (secret, sizeof (secret));
	wg_memzero (buf, sizeof (buf));
}

void wg_kdf3 (
	uint8_t t1[WG_HASH_LEN],
	uint8_t t2[WG_HASH_LEN],
	uint8_t t3[WG_HASH_LEN],
	const uint8_t key[WG_HASH_LEN],
	const uint8_t *input,
	size_t input_len
)
{
	uint8_t secret[WG_HASH_LEN];
	uint8_t buf[WG_HASH_LEN + 1];
	uint8_t one = 1;

	wg_hmac_blake2s (secret, key, WG_HASH_LEN, input, input_len);
	wg_hmac_blake2s (t1, secret, WG_HASH_LEN, &one, 1);

	memcpy (buf, t1, WG_HASH_LEN);
	buf[WG_HASH_LEN] = 2;
	wg_hmac_blake2s (t2, secret, WG_HASH_LEN, buf, sizeof (buf));

	memcpy (buf, t2, WG_HASH_LEN);
	buf[WG_HASH_LEN] = 3;
	wg_hmac_blake2s (t3, secret, WG_HASH_LEN, buf, sizeof (buf));

	wg_memzero (secret, sizeof (secret));
	wg_memzero (buf, sizeof (buf));
}

//
// ChaCha20 & HChaCha20 (RFC 8439)
//

#define CHACHA_QR(a, b, c, d) \
	do { \
		a += b; d = wg_rotl32 (d ^ a, 16); \
		c += d; b = wg_rotl32 (b ^ c, 12); \
		a += b; d = wg_rotl32 (d ^ a, 8); \
		c += d; b = wg_rotl32 (b ^ c, 7); \
	} while (0)

static void chacha20_block (
	uint8_t out[64],
	const uint32_t state[16]
)
{
	uint32_t x[16];

	memcpy (x, state, sizeof (x));

	for (int i = 0; i < 10; i++)
	{
		CHACHA_QR (x[0], x[4], x[8], x[12]);
		CHACHA_QR (x[1], x[5], x[9], x[13]);
		CHACHA_QR (x[2], x[6], x[10], x[14]);
		CHACHA_QR (x[3], x[7], x[11], x[15]);
		CHACHA_QR (x[0], x[5], x[10], x[15]);
		CHACHA_QR (x[1], x[6], x[11], x[12]);
		CHACHA_QR (x[2], x[7], x[8], x[13]);
		CHACHA_QR (x[3], x[4], x[9], x[14]);
	}

	for (int i = 0; i < 16; i++)
		wg_store32_le (out + i * 4, x[i] + state[i]);
}

static void chacha20_init_state (
	uint32_t state[16],
	const uint8_t key[WG_KEY_LEN],
	uint32_t counter,
	const uint8_t nonce[WG_AEAD_NONCE_LEN]
)
{
	state[0] = 0x61707865u; // "expa"
	state[1] = 0x3320646Eu; // "nd 3"
	state[2] = 0x79622D32u; // "2-by"
	state[3] = 0x6B206574u; // "te k"

	for (int i = 0; i < 8; i++)
		state[4 + i] = wg_load32_le (key + i * 4);

	state[12] = counter;
	state[13] = wg_load32_le (nonce);
	state[14] = wg_load32_le (nonce + 4);
	state[15] = wg_load32_le (nonce + 8);
}

static void chacha20_xor (
	uint8_t *dst,
	const uint8_t *src,
	size_t len,
	const uint8_t key[WG_KEY_LEN],
	uint32_t counter,
	const uint8_t nonce[WG_AEAD_NONCE_LEN]
)
{
	uint32_t state[16];
	uint8_t stream[64];

	chacha20_init_state (state, key, counter, nonce);

	while (len > 0)
	{
		size_t chunk = len > 64 ? 64 : len;

		chacha20_block (stream, state);
		state[12] += 1;

		for (size_t i = 0; i < chunk; i++)
			dst[i] = src[i] ^ stream[i];

		dst += chunk;
		src += chunk;
		len -= chunk;
	}

	wg_memzero (state, sizeof (state));
	wg_memzero (stream, sizeof (stream));
}

void wg_hchacha20 (
	uint8_t subkey[WG_KEY_LEN],
	const uint8_t key[WG_KEY_LEN],
	const uint8_t nonce16[16]
)
{
	uint32_t x[16];

	x[0] = 0x61707865u;
	x[1] = 0x3320646Eu;
	x[2] = 0x79622D32u;
	x[3] = 0x6B206574u;

	for (int i = 0; i < 8; i++)
		x[4 + i] = wg_load32_le (key + i * 4);

	for (int i = 0; i < 4; i++)
		x[12 + i] = wg_load32_le (nonce16 + i * 4);

	for (int i = 0; i < 10; i++)
	{
		CHACHA_QR (x[0], x[4], x[8], x[12]);
		CHACHA_QR (x[1], x[5], x[9], x[13]);
		CHACHA_QR (x[2], x[6], x[10], x[14]);
		CHACHA_QR (x[3], x[7], x[11], x[15]);
		CHACHA_QR (x[0], x[5], x[10], x[15]);
		CHACHA_QR (x[1], x[6], x[11], x[12]);
		CHACHA_QR (x[2], x[7], x[8], x[13]);
		CHACHA_QR (x[3], x[4], x[9], x[14]);
	}

	for (int i = 0; i < 4; i++)
		wg_store32_le (subkey + i * 4, x[i]);

	for (int i = 0; i < 4; i++)
		wg_store32_le (subkey + 16 + i * 4, x[12 + i]);

	wg_memzero (x, sizeof (x));
}

//
// Poly1305 (RFC 8439, 26-bit limb arithmetic - portable without 128-bit integers)
//

typedef struct _WG_POLY1305_CTX
{
	uint32_t r[5];
	uint32_t h[5];
	uint32_t pad[4];
	uint8_t buf[16];
	size_t buflen;
} WG_POLY1305_CTX;

static void poly1305_init (
	WG_POLY1305_CTX *ctx,
	const uint8_t key[32]
)
{
	memset (ctx, 0, sizeof (*ctx));

	// r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
	ctx->r[0] = (wg_load32_le (key + 0)) & 0x3FFFFFFu;
	ctx->r[1] = (wg_load32_le (key + 3) >> 2) & 0x3FFFF03u;
	ctx->r[2] = (wg_load32_le (key + 6) >> 4) & 0x3FFC0FFu;
	ctx->r[3] = (wg_load32_le (key + 9) >> 6) & 0x3F03FFFu;
	ctx->r[4] = (wg_load32_le (key + 12) >> 8) & 0x00FFFFFu;

	ctx->pad[0] = wg_load32_le (key + 16);
	ctx->pad[1] = wg_load32_le (key + 20);
	ctx->pad[2] = wg_load32_le (key + 24);
	ctx->pad[3] = wg_load32_le (key + 28);
}

static void poly1305_blocks (
	WG_POLY1305_CTX *ctx,
	const uint8_t *m,
	size_t bytes,
	uint32_t hibit
)
{
	uint32_t r0 = ctx->r[0];
	uint32_t r1 = ctx->r[1];
	uint32_t r2 = ctx->r[2];
	uint32_t r3 = ctx->r[3];
	uint32_t r4 = ctx->r[4];

	uint32_t s1 = r1 * 5u;
	uint32_t s2 = r2 * 5u;
	uint32_t s3 = r3 * 5u;
	uint32_t s4 = r4 * 5u;

	uint32_t h0 = ctx->h[0];
	uint32_t h1 = ctx->h[1];
	uint32_t h2 = ctx->h[2];
	uint32_t h3 = ctx->h[3];
	uint32_t h4 = ctx->h[4];

	while (bytes >= 16)
	{
		h0 += (wg_load32_le (m + 0)) & 0x3FFFFFFu;
		h1 += (wg_load32_le (m + 3) >> 2) & 0x3FFFFFFu;
		h2 += (wg_load32_le (m + 6) >> 4) & 0x3FFFFFFu;
		h3 += (wg_load32_le (m + 9) >> 6) & 0x3FFFFFFu;
		h4 += (wg_load32_le (m + 12) >> 8) | hibit;

		uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
		uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
		uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
		uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
		uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

		uint32_t c;

		c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3FFFFFFu;
		d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3FFFFFFu;
		d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3FFFFFFu;
		d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3FFFFFFu;
		d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3FFFFFFu;
		h0 += c * 5u; c = (h0 >> 26); h0 &= 0x3FFFFFFu;
		h1 += c;

		m += 16;
		bytes -= 16;
	}

	ctx->h[0] = h0;
	ctx->h[1] = h1;
	ctx->h[2] = h2;
	ctx->h[3] = h3;
	ctx->h[4] = h4;
}

static void poly1305_update (
	WG_POLY1305_CTX *ctx,
	const uint8_t *m,
	size_t bytes
)
{
	if (!m || !bytes)
		return;

	if (ctx->buflen > 0)
	{
		size_t want = 16 - ctx->buflen;

		if (want > bytes)
			want = bytes;

		memcpy (ctx->buf + ctx->buflen, m, want);
		ctx->buflen += want;
		m += want;
		bytes -= want;

		if (ctx->buflen < 16)
			return;

		poly1305_blocks (ctx, ctx->buf, 16, 1u << 24);
		ctx->buflen = 0;
	}

	if (bytes >= 16)
	{
		size_t full = bytes & ~(size_t)15;

		poly1305_blocks (ctx, m, full, 1u << 24);
		m += full;
		bytes -= full;
	}

	if (bytes > 0)
	{
		memcpy (ctx->buf, m, bytes);
		ctx->buflen = bytes;
	}
}

static void poly1305_final (
	WG_POLY1305_CTX *ctx,
	uint8_t mac[16]
)
{
	if (ctx->buflen > 0)
	{
		ctx->buf[ctx->buflen++] = 1u;

		while (ctx->buflen < 16)
			ctx->buf[ctx->buflen++] = 0u;

		poly1305_blocks (ctx, ctx->buf, 16, 0u);
	}

	uint32_t h0 = ctx->h[0];
	uint32_t h1 = ctx->h[1];
	uint32_t h2 = ctx->h[2];
	uint32_t h3 = ctx->h[3];
	uint32_t h4 = ctx->h[4];
	uint32_t c;

	c = h1 >> 26; h1 &= 0x3FFFFFFu;
	h2 += c; c = h2 >> 26; h2 &= 0x3FFFFFFu;
	h3 += c; c = h3 >> 26; h3 &= 0x3FFFFFFu;
	h4 += c; c = h4 >> 26; h4 &= 0x3FFFFFFu;
	h0 += c * 5u; c = h0 >> 26; h0 &= 0x3FFFFFFu;
	h1 += c;

	// compute h + -p
	uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3FFFFFFu;
	uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3FFFFFFu;
	uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3FFFFFFu;
	uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3FFFFFFu;
	uint32_t g4 = h4 + c - (1u << 26);

	uint32_t mask = (g4 >> 31) - 1u;
	g0 &= mask;
	g1 &= mask;
	g2 &= mask;
	g3 &= mask;
	g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0;
	h1 = (h1 & mask) | g1;
	h2 = (h2 & mask) | g2;
	h3 = (h3 & mask) | g3;
	h4 = (h4 & mask) | g4;

	// h = h % (2^128)
	h0 = ((h0) | (h1 << 26)) & 0xFFFFFFFFu;
	h1 = ((h1 >> 6) | (h2 << 20)) & 0xFFFFFFFFu;
	h2 = ((h2 >> 12) | (h3 << 14)) & 0xFFFFFFFFu;
	h3 = ((h3 >> 18) | (h4 << 8)) & 0xFFFFFFFFu;

	// mac = (h + pad) % (2^128)
	uint64_t f;

	f = (uint64_t)h0 + ctx->pad[0]; h0 = (uint32_t)f;
	f = (uint64_t)h1 + ctx->pad[1] + (f >> 32); h1 = (uint32_t)f;
	f = (uint64_t)h2 + ctx->pad[2] + (f >> 32); h2 = (uint32_t)f;
	f = (uint64_t)h3 + ctx->pad[3] + (f >> 32); h3 = (uint32_t)f;

	wg_store32_le (mac + 0, h0);
	wg_store32_le (mac + 4, h1);
	wg_store32_le (mac + 8, h2);
	wg_store32_le (mac + 12, h3);

	wg_memzero (ctx, sizeof (*ctx));
}

//
// AEAD ChaCha20-Poly1305 & XChaCha20-Poly1305
//

static void aead_compute_tag (
	uint8_t tag[WG_AEAD_TAG_LEN],
	const uint8_t poly_key[32],
	const uint8_t *aad,
	size_t aad_len,
	const uint8_t *ct,
	size_t ct_len
)
{
	static const uint8_t zeros[16] = {0};
	WG_POLY1305_CTX pctx;
	uint8_t lens[16];

	poly1305_init (&pctx, poly_key);

	if (aad && aad_len > 0)
	{
		poly1305_update (&pctx, aad, aad_len);

		if (aad_len & 15u)
			poly1305_update (&pctx, zeros, 16u - (aad_len & 15u));
	}

	if (ct && ct_len > 0)
	{
		poly1305_update (&pctx, ct, ct_len);

		if (ct_len & 15u)
			poly1305_update (&pctx, zeros, 16u - (ct_len & 15u));
	}

	wg_store64_le (lens, (uint64_t)aad_len);
	wg_store64_le (lens + 8, (uint64_t)ct_len);
	poly1305_update (&pctx, lens, 16);

	poly1305_final (&pctx, tag);
}

static void aead_encrypt_nonce12 (
	uint8_t *dst,
	const uint8_t *src,
	size_t src_len,
	const uint8_t *aad,
	size_t aad_len,
	const uint8_t nonce[WG_AEAD_NONCE_LEN],
	const uint8_t key[WG_KEY_LEN]
)
{
	uint32_t state[16];
	uint8_t block0[64];

	chacha20_init_state (state, key, 0, nonce);
	chacha20_block (block0, state);

	if (src_len > 0)
		chacha20_xor (dst, src, src_len, key, 1, nonce);

	aead_compute_tag (dst + src_len, block0, aad, aad_len, dst, src_len);

	wg_memzero (state, sizeof (state));
	wg_memzero (block0, sizeof (block0));
}

static bool aead_decrypt_nonce12 (
	uint8_t *dst,
	const uint8_t *src,
	size_t src_len,
	const uint8_t *aad,
	size_t aad_len,
	const uint8_t nonce[WG_AEAD_NONCE_LEN],
	const uint8_t key[WG_KEY_LEN]
)
{
	uint32_t state[16];
	uint8_t block0[64];
	uint8_t computed_tag[WG_AEAD_TAG_LEN];
	size_t ct_len;
	bool ok;

	if (src_len < WG_AEAD_TAG_LEN)
		return false;

	ct_len = src_len - WG_AEAD_TAG_LEN;

	chacha20_init_state (state, key, 0, nonce);
	chacha20_block (block0, state);

	aead_compute_tag (computed_tag, block0, aad, aad_len, src, ct_len);

	ok = wg_memcmp_ct (computed_tag, src + ct_len, WG_AEAD_TAG_LEN);

	if (ok && ct_len > 0)
		chacha20_xor (dst, src, ct_len, key, 1, nonce);

	wg_memzero (state, sizeof (state));
	wg_memzero (block0, sizeof (block0));
	wg_memzero (computed_tag, sizeof (computed_tag));

	return ok;
}

void wg_aead_encrypt (
	uint8_t *dst,
	const uint8_t *src,
	size_t src_len,
	const uint8_t *aad,
	size_t aad_len,
	uint64_t nonce,
	const uint8_t key[WG_KEY_LEN]
)
{
	uint8_t nonce12[WG_AEAD_NONCE_LEN] = {0};

	wg_store64_le (nonce12 + 4, nonce);
	aead_encrypt_nonce12 (dst, src, src_len, aad, aad_len, nonce12, key);
}

bool wg_aead_decrypt (
	uint8_t *dst,
	const uint8_t *src,
	size_t src_len,
	const uint8_t *aad,
	size_t aad_len,
	uint64_t nonce,
	const uint8_t key[WG_KEY_LEN]
)
{
	uint8_t nonce12[WG_AEAD_NONCE_LEN] = {0};

	wg_store64_le (nonce12 + 4, nonce);
	return aead_decrypt_nonce12 (dst, src, src_len, aad, aad_len, nonce12, key);
}

void wg_xaead_encrypt (
	uint8_t *dst,
	const uint8_t *src,
	size_t src_len,
	const uint8_t *aad,
	size_t aad_len,
	const uint8_t nonce[WG_XAEAD_NONCE_LEN],
	const uint8_t key[WG_KEY_LEN]
)
{
	uint8_t subkey[WG_KEY_LEN];
	uint8_t nonce12[WG_AEAD_NONCE_LEN] = {0};

	wg_hchacha20 (subkey, key, nonce);
	memcpy (nonce12 + 4, nonce + 16, 8);
	aead_encrypt_nonce12 (dst, src, src_len, aad, aad_len, nonce12, subkey);
	wg_memzero (subkey, sizeof (subkey));
}

bool wg_xaead_decrypt (
	uint8_t *dst,
	const uint8_t *src,
	size_t src_len,
	const uint8_t *aad,
	size_t aad_len,
	const uint8_t nonce[WG_XAEAD_NONCE_LEN],
	const uint8_t key[WG_KEY_LEN]
)
{
	uint8_t subkey[WG_KEY_LEN];
	uint8_t nonce12[WG_AEAD_NONCE_LEN] = {0};
	bool ok;

	wg_hchacha20 (subkey, key, nonce);
	memcpy (nonce12 + 4, nonce + 16, 8);
	ok = aead_decrypt_nonce12 (dst, src, src_len, aad, aad_len, nonce12, subkey);
	wg_memzero (subkey, sizeof (subkey));

	return ok;
}

//
// TAI64N timestamp
//

void wg_tai64n_encode (
	uint8_t out[WG_TAI64N_LEN],
	uint64_t unix_sec,
	uint32_t nsec
)
{
	uint64_t tai_sec = 0x400000000000000AuLL + unix_sec;

	wg_store64_be (out, tai_sec);
	wg_store32_be (out + 8, nsec);
}

void wg_tai64n_now (
	uint8_t out[WG_TAI64N_LEN]
)
{
	uint64_t unix_sec = 0;
	uint32_t nsec = 0;

#if defined(_WIN32)
	FILETIME ft;
	ULARGE_INTEGER uli;

	GetSystemTimeAsFileTime (&ft);
	uli.LowPart = ft.dwLowDateTime;
	uli.HighPart = ft.dwHighDateTime;

	// Windows FILETIME epoch is 1601-01-01; Unix epoch is 1970-01-01 (11644473600 seconds)
	if (uli.QuadPart >= 116444736000000000ULL)
	{
		uint64_t t100ns = uli.QuadPart - 116444736000000000ULL;
		unix_sec = t100ns / 10000000ULL;
		nsec = (uint32_t)((t100ns % 10000000ULL) * 100ULL);
	}
#else
	struct timespec ts;

	if (clock_gettime (CLOCK_REALTIME, &ts) == 0)
	{
		unix_sec = (uint64_t)ts.tv_sec;
		nsec = (uint32_t)ts.tv_nsec;
	}
#endif

	// WireGuard reduces precision of nanoseconds to prevent timing side channels (mask lower 24 bits? WireGuard clears lower 16MB ~ 16ms)
	// Standard WireGuard clears bottom 24 bits of nsec, keeping ~16.7ms granularity, or full precision is also valid.
	wg_tai64n_encode (out, unix_sec, nsec);
}

//
// Base64 encoding/decoding (strict RFC 4648 for 32-byte WireGuard keys)
//

static int b64_val (
	char c
)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;

	return -1;
}

bool wg_base64_decode_key (
	uint8_t out[WG_KEY_LEN],
	const char *b64,
	size_t b64_len
)
{
	uint8_t tmp[WG_KEY_LEN];
	size_t j = 0;

	if (!out || !b64 || b64_len != WG_KEY_BASE64_LEN)
		return false;

	if (b64[43] != '=')
		return false;

	for (size_t i = 0; i < 40; i += 4)
	{
		int v0 = b64_val (b64[i + 0]);
		int v1 = b64_val (b64[i + 1]);
		int v2 = b64_val (b64[i + 2]);
		int v3 = b64_val (b64[i + 3]);

		if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0)
			return false;

		uint32_t triple = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) | ((uint32_t)v2 << 6) | (uint32_t)v3;
		tmp[j++] = (uint8_t)((triple >> 16) & 0xFFu);
		tmp[j++] = (uint8_t)((triple >> 8) & 0xFFu);
		tmp[j++] = (uint8_t)(triple & 0xFFu);
	}

	// Final 3 base64 chars + '=' -> 2 bytes (30 + 2 = 32)
	{
		int v0 = b64_val (b64[40]);
		int v1 = b64_val (b64[41]);
		int v2 = b64_val (b64[42]);

		if (v0 < 0 || v1 < 0 || v2 < 0)
			return false;

		// Low 2 bits of v2 must be zero for canonical encoding
		if ((v2 & 3) != 0)
			return false;

		uint32_t triple = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) | ((uint32_t)v2 << 6);
		tmp[j++] = (uint8_t)((triple >> 16) & 0xFFu);
		tmp[j++] = (uint8_t)((triple >> 8) & 0xFFu);
	}

	memcpy (out, tmp, WG_KEY_LEN);
	wg_memzero (tmp, sizeof (tmp));

	return true;
}

void wg_base64_encode_key (
	char out[WG_KEY_BASE64_LEN + 1],
	const uint8_t key[WG_KEY_LEN]
)
{
	static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t o = 0;

	for (size_t i = 0; i < 30; i += 3)
	{
		uint32_t triple = ((uint32_t)key[i] << 16) | ((uint32_t)key[i + 1] << 8) | (uint32_t)key[i + 2];
		out[o++] = table[(triple >> 18) & 63u];
		out[o++] = table[(triple >> 12) & 63u];
		out[o++] = table[(triple >> 6) & 63u];
		out[o++] = table[triple & 63u];
	}

	{
		uint32_t triple = ((uint32_t)key[30] << 16) | ((uint32_t)key[31] << 8);
		out[o++] = table[(triple >> 18) & 63u];
		out[o++] = table[(triple >> 12) & 63u];
		out[o++] = table[(triple >> 6) & 63u];
		out[o++] = '=';
	}

	out[o] = '\0';
}

//
// Cryptographic random bytes
//

bool wg_random_bytes (
	uint8_t *buf,
	size_t len
)
{
	if (!buf || !len)
		return false;

#if defined(_WIN32)
	return (BCryptGenRandom (NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0);
#else
	int fd = open ("/dev/urandom", O_RDONLY);

	if (fd < 0)
		return false;

	size_t total = 0;

	while (total < len)
	{
		ssize_t r = read (fd, buf + total, len - total);

		if (r <= 0)
		{
			close (fd);
			return false;
		}

		total += (size_t)r;
	}

	close (fd);
	return true;
#endif
}
