// simplewall
// Copyright (c) 2016-2026 Henry++
// WireGuard cryptography primitives (X25519, BLAKE2s, ChaCha20-Poly1305, XChaCha20-Poly1305, TAI64N, Base64)

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WG_KEY_LEN 32
#define WG_HASH_LEN 32
#define WG_MAC_LEN 16
#define WG_COOKIE_LEN 16
#define WG_AEAD_TAG_LEN 16
#define WG_AEAD_NONCE_LEN 12
#define WG_XAEAD_NONCE_LEN 24
#define WG_TAI64N_LEN 12
#define WG_KEY_BASE64_LEN 44

typedef struct _WG_BLAKE2S_CTX
{
	uint32_t h[8];
	uint32_t t[2];
	uint32_t f[2];
	uint8_t buf[64];
	size_t buflen;
	size_t outlen;
} WG_BLAKE2S_CTX, *PWG_BLAKE2S_CTX;

// Constant-time utilities
void wg_memzero (
	void *ptr,
	size_t len
);

bool wg_memcmp_ct (
	const void *a,
	const void *b,
	size_t len
);

bool wg_is_zero (
	const uint8_t *buf,
	size_t len
);

// Curve25519 / X25519 (RFC 7748)
void wg_x25519_clamp (
	uint8_t key[WG_KEY_LEN]
);

bool wg_x25519 (
	uint8_t out[WG_KEY_LEN],
	const uint8_t scalar[WG_KEY_LEN],
	const uint8_t point[WG_KEY_LEN]
);

void wg_x25519_public_key (
	uint8_t pub[WG_KEY_LEN],
	const uint8_t priv[WG_KEY_LEN]
);

// BLAKE2s (RFC 7693)
void wg_blake2s_init (
	PWG_BLAKE2S_CTX ctx,
	size_t outlen,
	const uint8_t *key,
	size_t keylen
);

void wg_blake2s_update (
	PWG_BLAKE2S_CTX ctx,
	const uint8_t *in,
	size_t inlen
);

void wg_blake2s_final (
	PWG_BLAKE2S_CTX ctx,
	uint8_t *out
);

void wg_blake2s (
	uint8_t *out,
	size_t outlen,
	const uint8_t *key,
	size_t keylen,
	const uint8_t *in,
	size_t inlen
);

void wg_blake2s_2 (
	uint8_t out[WG_HASH_LEN],
	const uint8_t *in1,
	size_t in1_len,
	const uint8_t *in2,
	size_t in2_len
);

void wg_hmac_blake2s (
	uint8_t out[WG_HASH_LEN],
	const uint8_t *key,
	size_t keylen,
	const uint8_t *in,
	size_t inlen
);

void wg_kdf1 (
	uint8_t t1[WG_HASH_LEN],
	const uint8_t key[WG_HASH_LEN],
	const uint8_t *input,
	size_t input_len
);

void wg_kdf2 (
	uint8_t t1[WG_HASH_LEN],
	uint8_t t2[WG_HASH_LEN],
	const uint8_t key[WG_HASH_LEN],
	const uint8_t *input,
	size_t input_len
);

void wg_kdf3 (
	uint8_t t1[WG_HASH_LEN],
	uint8_t t2[WG_HASH_LEN],
	uint8_t t3[WG_HASH_LEN],
	const uint8_t key[WG_HASH_LEN],
	const uint8_t *input,
	size_t input_len
);

// ChaCha20-Poly1305 (RFC 8439) & XChaCha20-Poly1305 (for WireGuard cookies)
void wg_hchacha20 (
	uint8_t subkey[WG_KEY_LEN],
	const uint8_t key[WG_KEY_LEN],
	const uint8_t nonce16[16]
);

void wg_aead_encrypt (
	uint8_t *dst,
	const uint8_t *src,
	size_t src_len,
	const uint8_t *aad,
	size_t aad_len,
	uint64_t nonce,
	const uint8_t key[WG_KEY_LEN]
);

bool wg_aead_decrypt (
	uint8_t *dst,
	const uint8_t *src,
	size_t src_len,
	const uint8_t *aad,
	size_t aad_len,
	uint64_t nonce,
	const uint8_t key[WG_KEY_LEN]
);

void wg_xaead_encrypt (
	uint8_t *dst,
	const uint8_t *src,
	size_t src_len,
	const uint8_t *aad,
	size_t aad_len,
	const uint8_t nonce[WG_XAEAD_NONCE_LEN],
	const uint8_t key[WG_KEY_LEN]
);

bool wg_xaead_decrypt (
	uint8_t *dst,
	const uint8_t *src,
	size_t src_len,
	const uint8_t *aad,
	size_t aad_len,
	const uint8_t nonce[WG_XAEAD_NONCE_LEN],
	const uint8_t key[WG_KEY_LEN]
);

// TAI64N timestamp (12 bytes big-endian)
void wg_tai64n_encode (
	uint8_t out[WG_TAI64N_LEN],
	uint64_t unix_sec,
	uint32_t nsec
);

void wg_tai64n_now (
	uint8_t out[WG_TAI64N_LEN]
);

// Base64 encoding/decoding
bool wg_base64_decode_key (
	uint8_t out[WG_KEY_LEN],
	const char *b64,
	size_t b64_len
);

void wg_base64_encode_key (
	char out[WG_KEY_BASE64_LEN + 1],
	const uint8_t key[WG_KEY_LEN]
);

// Cryptographic random bytes (BCryptGenRandom on Windows, /dev/urandom on POSIX)
bool wg_random_bytes (
	uint8_t *buf,
	size_t len
);

#ifdef __cplusplus
}
#endif
